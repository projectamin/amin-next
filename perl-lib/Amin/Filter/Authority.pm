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
#              navigate, form controls, media fetches).  §5.7
#   egress   — effects the machine itself will take (command, exec, spawn,
#              signal, sandbox, net, ai, ucc, sec, storage).  §5.5
#
# The capability grammar is the same in both domains:
#
#   *                       everything in the domain
#   swap                    any qualifier of that capability
#   swap:activity-lane      only that qualifier (capability mode 'exact')
#   navigate:https          only https (capability mode 'scheme')
#   ai:chat                 only that local name (capability mode 'local')
#   sandbox                 has no qualifier (capability mode 'none')
#
# Unknown capability names are a logged error and are ignored — a typo can
# only narrow what is allowed, never widen it.
#
# Activation is explicit: with no `grant` at all the filter is inert (a host
# that trusts everything it streams is unchanged).  Once a grant is supplied —
# even an empty one — the gate is on, and an empty grant seals the document:
# every effectful element is refused.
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
#   grant_kind()   which request grant this gate consumes ("ui", "egress")
#   rc()           numeric rc emitted on a refusal
#   effects()      { "{ns}local" => [capability, qualifier-attribute] }
#   grant_modes()  { capability => exact | scheme | local | none }
#
# The qualifier of an element is the named attribute's value (scheme: its URL
# scheme), the element's local name for mode 'local', or nothing for 'none'.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'XML::SAX::Base';
use Class::Tiny qw(Handler Log Mode Name Element grant);

use Amin qw(NS);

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
        my @qual = $self->_qualifier($cap, $e->{Attributes}, $attr, $ln);
        unless ($self->_allowed($cap, \@qual)) {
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
sub _terms ($self) {
    return $self->{_terms} if exists $self->{_terms};
    $self->{_modes} //= $self->grant_modes;
    my $grant = $self->grant;
    return $self->{_terms} = undef unless defined $grant;
    my $domain = $self->domain;
    my @tokens = ref $grant eq 'ARRAY' ? $grant->@* : split /[\s,]+/, $grant;
    my %terms;
    for my $tok (@tokens) {
        next unless defined $tok && length $tok;
        if ($tok eq '*') { $terms{'*'} = 1; next }
        my ($cap, $qual) = split /:/, $tok, 2;
        unless (defined $cap && $self->{_modes}{$cap}) {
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

# An element is allowed when the grant names its capability outright or any
# of the identities the element offers.  Several identities exist where the
# consuming filter itself accepts several attribute names (signal's target /
# id / spawn_id / pid, spawn's name / id); a grant token matching either is
# inside the grant.
sub _allowed ($self, $cap, $quals) {
    my $t = $self->_terms // return 1;   # no grant declared: filter inert
    return 1 if $t->{'*'};
    return 1 if $t->{$cap};
    for my $q ($quals->@*) {
        next unless length $q;
        return 1 if $t->{"$cap:$q"};
    }
    return 0;
}

# Qualifier identity: names and ids compare exactly; schemes compare
# case-insensitively, as URL schemes do.
sub _norm ($self, $cap, $qual) {
    my $mode = $self->{_modes}{$cap} // 'exact';
    return '' if $mode eq 'none';
    return $mode eq 'scheme' ? lc $qual : $qual;
}

# The identities the element offers for its capability, in the filter's own
# preference order.  `$attr` is a single attribute name or a list of them
# (first present, non-empty value wins, exactly as the consuming filters
# read them); 'local' mode names the element itself; 'none' offers nothing.
sub _qualifier ($self, $cap, $attrs, $attr, $ln) {
    my $mode = $self->{_modes}{$cap} // 'exact';
    return () if $mode eq 'none';
    return ($ln) if $mode eq 'local';
    my @names = ref $attr eq 'ARRAY' ? $attr->@*
              : (defined $attr && length $attr) ? ($attr) : ();
    my @out;
    NAME: for my $name (@names) {
        for my $k (keys %{ $attrs // {} }) {
            my $a = $attrs->{$k} // next;
            next unless ($a->{LocalName} // '') eq $name;
            my $v = $a->{Value};
            next NAME unless defined $v && length $v;
            if ($mode eq 'exact') { push @out, $self->_norm($cap, $v) }
            elsif ($v =~ m{\A([A-Za-z][A-Za-z0-9+.\-]*):}) { push @out, lc $1 }
            last NAME;
        }
    }
    return @out;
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
