package Amin::Filter::Authority;

# authority — the grant-driven gate for effectful elements.
#
# A response is a SAX/BSAX stream, not a document: the consumer acts on
# element N while elements N+1… are still arriving, so no whole-document
# signature can authorize anything.  Trust is therefore decided here, per
# element, against a grant that is known before the stream starts and
# forwarded immediately — nothing is buffered, nothing waits for the end.
#
# Each subclass names one domain of effects (a closed-world table of clark
# names → capability + qualifier) and one request grant:
#
#   ui       — actionable presentation the consumer will take (swap,
#              navigate, form submission, media fetches).  §5.7
#   egress   — effects the machine itself will take (command, exec, spawn,
#              signal, sandbox, net, proxy dials, ai, ucc, sec, storage, and
#              the vol/mount/migrate/secret/autoscale/rc data plane).  §5.5
#
# Both domains consume ONE request `grant` (a string or list of capability
# tokens).  Subclasses register their capability names via
# register_capabilities(); a term belonging to the other domain is ignored
# silently in this domain (still fail-closed), while a globally unknown token
# is logged as an error and ignored — a typo can only narrow what is allowed,
# never widen it.  In the canonical chain the host's grant is a fallback: when
# ZCap verifies a request/document token it publishes that token's signed v2
# permissions to the shared request scope, and from then on those permissions
# — including an empty list, or a legacy v1 token with none — are
# authoritative, so untrusted host grant text cannot widen the verified scope.
#
# Activation is explicit: with no verified token and no `grant` the filter is
# inert (a host that trusts everything it streams is unchanged).  Once a grant
# or verified token is present, the gate is on; an empty grant seals the
# document: every effectful element is refused.
#
# A refusal ends the response, it does not skip an element.  The subtree is
# dropped and <amin:result><amin:status rc="…" exit_kind="out_of_grant"
# …/></amin:result> is emitted in its place, then the document is sealed: every
# later element is a no-op — its content never reaches the consumer and it is
# never projected — and only the elements already forwarded are closed, so the
# output still terminates cleanly.  One violation is enough to distrust the
# remainder; partial trust is what a gate exists to prevent.  This mirrors the
# command layer's fail-fast latch (Amin::Log::Standard::halt): one error is
# logged, and nothing after it runs.
#
# Subclass contract:
#   domain()       short label in log lines ("ui", "egress")
#   grant_kind()   which grant vocabulary this gate owns ("ui", "egress")
#   rc()           numeric rc emitted on a refusal
#   effects()      { "{ns}local" => [capability, qualifier-attribute] };
#                  the attribute may be a list of names, tried in order
#   grant_modes()  { capability => exact | scheme | host | local | none }
#
# The qualifier of an element is the named attribute's value (scheme: its URL
# scheme; host: lowercased), the element's local name for mode 'local', or
# nothing for 'none'.  With several names, the first one carrying a non-empty
# value is the identity — the same attribute the consuming filter reads.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'XML::SAX::Base';
use Class::Tiny qw(Handler Log Mode Name Element grant scope);

use Amin qw(NS);

# Every capability known to any loaded authority domain.  A grant is written
# once for the whole request and handed to both gates; a capability owned by
# the other domain is ignored silently, while a name no domain knows is still
# a logged error (a typo narrows, never widens).
my %KNOWN_CAPS;
sub register_capabilities ($class, @caps) {
    $KNOWN_CAPS{$_} = 1 for @caps;
    return;
}
sub known_capability ($class, $cap) { $KNOWN_CAPS{$cap} // 0 }

sub exit_kind { 'out_of_grant' }

sub start_document ($self, $doc = {}) {
    $self->{_eff}    = $self->effects;
    $self->{_modes}  = $self->grant_modes;
    $self->{_rc}     = $self->rc;
    $self->{_skip}   = 0;   # depth inside a refused subtree
    $self->{_sealed} = 0;   # first refusal seen: later elements are no-ops
    $self->{_sink}   = 0;   # swallowed starts still waiting for their close
    $self->{_depth}  = 0;   # forwarded elements still open downstream
    return $self->SUPER::start_document($doc);
}

sub start_element ($self, $e) {
    if ($self->{_skip})   { $self->{_skip}++; return }
    if ($self->{_sealed}) { $self->{_sink}++; return }
    my $ln = $e->{LocalName} // '';
    my $ns = $e->{NamespaceURI} // '';
    if (length $ln && (my $eff = $self->{_eff}{"{$ns}$ln"})) {
        my ($cap, $attr) = $eff->@*;
        my $terms   = $self->_terms;
        my $qualify = $terms && !$terms->{'*'} && !$terms->{$cap};
        my @qual    = $qualify
            ? $self->_qualifier($cap, $e->{Attributes}, $attr, $ln)
            : ();
        unless ($self->_allowed($cap, \@qual, $terms)) {
            $self->_deny($e, $ln, $cap, @qual ? $qual[0] : '');
            $self->{_skip} = 1;
            $self->_seal(_display($e, $ln));
            return;
        }
    }
    $self->{_depth}++;
    return $self->SUPER::start_element($e);
}

sub characters ($self, $c) {
    return if $self->{_skip} || $self->{_sealed};
    return $self->SUPER::characters($c);
}

# After a seal only the closes of already-forwarded elements travel on: the
# swallowed starts close into nothing, and the open ancestors reach their ends,
# so the document is truncated at the refusal yet still well-formed.
sub end_element ($self, $e) {
    if ($self->{_skip}) { $self->{_skip}--; return }
    if ($self->{_sink}) { $self->{_sink}--; return }
    if ($self->{_sealed}) {
        return unless $self->{_depth};
        $self->{_depth}--;
        return $self->SUPER::end_element($e);
    }
    $self->{_depth}-- if $self->{_depth};
    return $self->SUPER::end_element($e);
}

# The grant parsed into terms, or undef when no grant was declared (inert).
# XML::SAX::Base supplies this class's constructor (it does not call BUILD),
# so the parse is done here on first use rather than at construction.
#
# A verified ZCap token's permissions are authoritative: when one has been
# verified for this request (`scope->{seq} > 0`), its permission list replaces
# the host-provided grant — even when empty, which activates the gate and
# seals the stream read-only.  Without a verified token the host's single
# `grant` applies (tokenless streams are inert unless one is supplied).
sub _terms ($self) {
    my $scope = $self->scope;
    my $seq = ref($scope) eq 'HASH' ? ($scope->{seq} // 0) : 0;
    if (exists $self->{_terms} && ($self->{_terms_seq} // 0) == $seq) {
        return $self->{_terms};
    }
    $self->{_terms_seq} = $seq;
    $self->{_modes} //= $self->grant_modes;
    my $grant = $seq > 0 ? ($scope->{permissions} // []) : $self->grant;
    return $self->{_terms} = undef unless defined $grant;
    my $domain = $self->domain;
    my @tokens = ref $grant eq 'ARRAY' ? $grant->@* : split /[\s,]+/, $grant;
    my %terms;
    for my $tok (@tokens) {
        next unless defined $tok && length $tok;
        if ($tok eq '*') { $terms{'*'} = 1; next }
        my ($cap, $qual) = split /:/, $tok, 2;
        unless (defined $cap && $self->{_modes}{$cap}) {
            # capability owned by another authority domain (ui vs egress):
            # the shared grant carries both vocabularies
            next if defined $cap && __PACKAGE__->known_capability($cap);
            $self->Log && $self->Log->error(
                "[$domain/authority] unknown capability '$tok' ignored (fail-closed)");
            next;
        }
        if (defined $qual) {
            unless (length $qual) {
                # 'cap:' widens to a bare 'cap' if accepted as an empty
                # qualifier — a typo must narrow, never widen.
                $self->Log && $self->Log->error(
                    "[$domain/authority] capability '$tok' has an empty qualifier — ignored (fail-closed)");
                next;
            }
            $terms{"$cap:" . $self->_norm($cap, $qual)} = 1;
        }
        else { $terms{$cap} = 1 }
    }
    return $self->{_terms} = \%terms;
}

# An element is allowed when the grant names its capability outright or the
# one identity the element presents.  Where the consuming filter accepts
# several attribute names (signal's target / id / spawn_id / pid), the first
# name carrying a value is the identity — the same one the filter will act
# on — so a grant on a name the filter will not read does not admit it.
sub _allowed ($self, $cap, $quals, $terms) {
    return 1 unless $terms;              # no grant declared: filter inert
    return 1 if $terms->{'*'};
    return 1 if $terms->{$cap};
    for my $q ($quals->@*) {
        next unless length $q;
        return 1 if $terms->{"$cap:$q"};
    }
    return 0;
}

# Qualifier identity: names and ids compare exactly; schemes and hosts
# compare case-insensitively (URL schemes and DNS names are).
sub _norm ($self, $cap, $qual) {
    my $mode = $self->{_modes}{$cap} // 'exact';
    return '' if $mode eq 'none';
    return ($mode eq 'scheme' || $mode eq 'host') ? lc $qual : $qual;
}

# The identities the element offers for its capability, in the filter's own
# preference order.  `$attr` is a single attribute name or a list of them:
# the first name with a non-empty value is the identity, and a name with no
# non-empty value falls through to the next — exactly how Signal/Spawn's
# _find_attr resolves them.  Duplicate local names in other namespaces are
# resolved the same way (first non-empty in the shared hash order), so an
# empty shadow attribute cannot hide the value the filter will act on.
# 'local' mode names the element itself; 'none' offers nothing.
sub _qualifier ($self, $cap, $attrs, $attr, $ln) {
    my $mode = $self->{_modes}{$cap} // 'exact';
    return () if $mode eq 'none';
    return ($ln) if $mode eq 'local';
    my @names = ref $attr eq 'ARRAY' ? $attr->@*
              : (defined $attr && length $attr) ? ($attr) : ();
    return () unless @names;
    # Single name is the common case: one scan, no bookkeeping.  With a
    # list, names are tried in order and the first one carrying a value IS
    # the identity — later names are fallbacks and must not admit it too.
    if (@names == 1) {
        my $name = $names[0];
        for my $a (values %{ $attrs // {} }) {
            next unless ref $a eq 'HASH' && ($a->{LocalName} // '') eq $name;
            my $v = $a->{Value};
            next unless defined $v && length $v;
            return $self->_qvalue($mode, $v);
        }
        return ();
    }
    for my $name (@names) {
        for my $a (values %{ $attrs // {} }) {
            next unless ref $a eq 'HASH' && ($a->{LocalName} // '') eq $name;
            my $v = $a->{Value};
            next unless defined $v && length $v;
            return $self->_qvalue($mode, $v);
        }
    }
    return ();
}

sub _qvalue ($self, $mode, $v) {
    return ($v)    if $mode eq 'exact';
    return (lc $v) if $mode eq 'host';
    return (lc $1) if $v =~ m{\A([A-Za-z][A-Za-z0-9+.\-]*):};
    return ();
}

sub _display ($e, $ln) {
    my $p = $e->{Prefix} // '';
    return length $p ? "$p:$ln" : $ln;
}

sub _deny ($self, $e, $ln, $cap, $qual) {
    my $disp = _display($e, $ln);
    my $need = length $qual ? "$cap:$qual" : $cap;
    my $domain = $self->domain;
    $self->Log && $self->Log->error(
        "[$domain/authority] <$disp> refused: '$need' is not in the grant — subtree dropped");
    my $res = _amin_elt('result', {});
    my $st  = _amin_elt('status', {
        rc         => sprintf('%+d', $self->{_rc}),
        exit_kind  => $self->exit_kind,
        element    => $ln,
        capability => $cap,
        target     => $qual,
        msg        => "$disp is outside the grant (needs $need)",
    });
    $self->SUPER::start_element($res);
    $self->SUPER::start_element($st);
    $self->SUPER::end_element($st);
    $self->SUPER::end_element($res);
    return;
}

# Fail-fast, once.  The latch is local to this filter (not the shared Log's):
# the Dispatcher's halt would forward the rest — including the refused
# subtree's own events — straight to the output handler, so the content a
# gate just refused would be serialized.  Sealing here instead drops it and
# everything after it, and closes only what was already forwarded.
sub _seal ($self, $disp) {
    $self->{_sealed} = 1;
    $self->Log && $self->Log->error(
        "[halt] run aborted at the first out-of-grant element (<$disp>); "
      . 'later elements are not processed');
    return;
}

sub _amin_elt ($ln, $attrs) {
    my $uri = NS();
    my %a;
    for my $k (sort keys %$attrs) {
        $a{"{$uri}$k"} = {
            Name         => "amin:$k",
            LocalName    => $k,
            Prefix       => 'amin',
            NamespaceURI => $uri,
            Value        => "$attrs->{$k}",
        };
    }
    return {
        Name         => "amin:$ln",
        LocalName    => $ln,
        Prefix       => 'amin',
        NamespaceURI => $uri,
        Attributes   => \%a,
    };
}

1;
