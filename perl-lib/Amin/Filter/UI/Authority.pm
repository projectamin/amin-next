package Amin::Filter::UI::Authority;

# ui: authority — the grant-driven gate for actionable ui: elements.
#
# The generic machinery (grant grammar, per-element decision, seal on the
# first violation, balanced close) lives in Amin::Filter::Authority.  This
# class names the ui: domain: which kinds are effects, what each costs, and
# what names the thing it acts on.
#
# Actionable kinds are the ones a browser (or a render host) turns into an
# effect: swap (DOM injection), navigate (navigation), form (submission), and
# image/asyncimage/audio (network fetches).  They must be named by the grant.
# Form controls (field/select/option/button) are data: the enclosing ui:form
# owns the action, and no target reads an action off the control itself.
# Every other ui: kind passes untouched, as does the whole non-ui: stream.
#
# Always present at `late`, element-agnostic, ahead of every ui: render filter
# in the chain, so a denied element is never projected by any dialect — and
# neither is anything after it.  It shares the single request `grant` with the
# egress gate; a verified ZCap token's permissions are authoritative.

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::Authority';

our $UI_NS = 'http://projectamin.org/ns/ui/1';

sub domain     { 'ui' }
sub grant_kind { 'ui' }
sub rc         { -5201 }

# The actionable kinds, the capability each needs, and the attribute that
# names what it acts on — the one the render targets actually read: image's
# src is its title, asyncimage's is url, audio's is src (title as fallback).
# A kind not listed here is data; this map is the closed-world statement of
# effect for the ui: domain.
sub effects {
    state $e = {
        "{$UI_NS}swap"       => ['swap',     'for'],
        "{$UI_NS}navigate"   => ['navigate', 'to'],
        "{$UI_NS}form"       => ['form',     'action'],
        "{$UI_NS}image"      => ['fetch',    'title'],
        "{$UI_NS}asyncimage" => ['fetch',    'url'],
        "{$UI_NS}audio"      => ['fetch',    [qw(src title)]],
    };
    return $e;
}

# Ids and action names compare exactly; schemes compare case-insensitively.
sub grant_modes {
    state $m = { swap => 'exact', navigate => 'scheme',
                 form => 'exact', fetch    => 'scheme' };
    return $m;
}

Amin::Filter::Authority->register_capabilities(keys %{ __PACKAGE__->grant_modes });

1;
