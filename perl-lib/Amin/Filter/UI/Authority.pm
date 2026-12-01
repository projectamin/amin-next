package Amin::Filter::UI::Authority;

# ui: authority — the grant-driven gate for actionable ui: elements.
#
# A response is a SAX/BSAX stream, not a document: the consumer acts on
# element N while elements N+1… are still arriving, so no whole-document
# signature can authorize anything.  Trust is therefore decided here, per
# element, against a grant that is known before the stream starts and
# forwarded immediately — nothing is buffered, nothing waits for the end.
#
# Actionable kinds are the ones a browser (or a render host) turns into an
# effect: swap (DOM injection), navigate (navigation), form controls
# (submission), and image/asyncimage/audio (network fetches).  They must be
# named by the grant.  Every other ui: kind is data and passes untouched, as
# does the whole non-ui: stream.
#
# Grants are capability tokens, optionally scoped by the thing they act on:
#
#   *                       everything actionable
#   swap                    any swappable target
#   swap:activity-lane      only a swap addressed at that element id
#   navigate:https          only https navigation
#   form:send               only that declared action
#   fetch:https             only https media
#
# Unknown capability names are a logged error and are ignored — a typo can
# only narrow what is allowed, never widen it.
#
# Activation is explicit: with no `grant` at all the filter is inert (a host
# that trusts everything it renders is unchanged).  Once a grant is supplied —
# even an empty one — the gate is on, and an empty grant seals the document:
# every actionable element is refused.
#
# A refusal ends the response, it does not skip an element.  The subtree is
# dropped and <amin:result><amin:status rc="-5201" exit_kind="ui_out_of_grant"
# …/></amin:result> is emitted in its place, then the document is sealed: every
# later element is a no-op — its content never reaches the consumer and it is
# never projected — and only the elements already forwarded are closed, so the
# output still terminates cleanly.  One violation is enough to distrust the
# remainder; partial trust is what a gate exists to prevent.  This mirrors the
# command layer's fail-fast latch (Amin::Log::Standard::halt): one error is
# logged, and nothing after it runs.
#
# Always present at `late`, element-agnostic, ahead of every ui: render filter
# in the chain, so a denied element is never projected by any dialect — and
# neither is anything after it.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'XML::SAX::Base';
use Class::Tiny qw(Handler Log Mode Name Element grant);

use Amin qw(NS);

our $UI_NS = 'http://projectamin.org/ns/ui/1';

use constant RC_OUT_OF_GRANT => -5201;

# The actionable kinds, the capability each needs, and the attribute that
# names what it acts on.  A kind not listed here is data; this map is the
# closed-world statement of effect.
my %EFFECT = (
    swap       => ['swap',     'for'],
    navigate   => ['navigate', 'to'],
    form       => ['form',     'action'],
    field      => ['form',     'action'],
    select     => ['form',     'action'],
    option     => ['form',     'action'],
    button     => ['form',     'action'],
    image      => ['fetch',    'url'],
    asyncimage => ['fetch',    'src'],
    audio      => ['fetch',    'src'],
);

my %CAPABILITY = map { $_ => 1 } qw(swap navigate form fetch);

# Qualifier identity: ids and action names compare exactly; schemes compare
# case-insensitively, as URL schemes do.
sub _norm_qual ($cap, $qual) {
    return ($cap eq 'swap' || $cap eq 'form') ? $qual : lc $qual;
}

sub start_document ($self, $doc = {}) {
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
    if (($e->{NamespaceURI} // '') eq $UI_NS && (my $eff = $EFFECT{$ln})) {
        my ($cap, $attr) = $eff->@*;
        my $qual = _qualifier($cap, $e->{Attributes}, $attr);
        unless ($self->_allowed($cap, $qual)) {
            $self->_deny($ln, $cap, $qual);
            $self->{_skip} = 1;
            $self->_seal($ln);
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
    my $grant = $self->grant;
    return $self->{_terms} = undef unless defined $grant;
    my @tokens = ref $grant eq 'ARRAY' ? $grant->@* : split /[\s,]+/, $grant;
    my %terms;
    for my $tok (@tokens) {
        next unless defined $tok && length $tok;
        if ($tok eq '*') { $terms{'*'} = 1; next }
        my ($cap, $qual) = split /:/, $tok, 2;
        unless (defined $cap && $CAPABILITY{$cap}) {
            $self->Log && $self->Log->error(
                "[ui/authority] unknown capability '$tok' ignored (fail-closed)");
            next;
        }
        if (defined $qual && length $qual) {
            $terms{"$cap:" . _norm_qual($cap, $qual)} = 1;
        }
        else { $terms{$cap} = 1 }
    }
    return $self->{_terms} = \%terms;
}

sub _allowed ($self, $cap, $qual) {
    my $t = $self->_terms // return 1;   # no grant declared: filter inert
    return 1 if $t->{'*'};
    return 1 if $t->{$cap};
    return (length $qual && $t->{"$cap:" . _norm_qual($cap, $qual)}) ? 1 : 0;
}

sub _qualifier ($cap, $attrs, $local) {
    return '' unless length $local;
    my ($val);
    for my $k (keys %{ $attrs // {} }) {
        my $a = $attrs->{$k} // next;
        next unless ($a->{LocalName} // '') eq $local;
        $val = $a->{Value} // '';
        last;
    }
    return '' unless defined $val;
    return $val if $cap eq 'swap' || $cap eq 'form';
    return lc($1) if $val =~ m{\A([A-Za-z][A-Za-z0-9+.\-]*):};
    return '';
}

sub _deny ($self, $ln, $cap, $qual) {
    my $need = length $qual ? "$cap:$qual" : $cap;
    $self->Log && $self->Log->error(
        "[ui/authority] <ui:$ln> refused: '$need' is not in the grant — subtree dropped");
    my $res = _amin_elt('result', {});
    my $st  = _amin_elt('status', {
        rc         => sprintf('%+d', RC_OUT_OF_GRANT),
        exit_kind  => 'ui_out_of_grant',
        element    => $ln,
        capability => $cap,
        target     => $qual,
        msg        => "ui:$ln is outside the grant (needs $need)",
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
sub _seal ($self, $ln) {
    $self->{_sealed} = 1;
    $self->Log && $self->Log->error(
        "[halt] run aborted at the first out-of-grant element (<ui:$ln>); "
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
