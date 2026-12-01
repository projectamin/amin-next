package Amin::Auth::Egress;

# egress — the grant-driven gate for effectful amin: elements.
#
# Server-to-server streams cross this gate.  Entry (Auth::ZCap) checks the
# document that *arrived*; it cannot see what the machine is about to *do*,
# and it does not interpret every effect kind.  A filter at `begin` or
# `permanent` emits straight into `middle`, past ZCap and Policy; a document
# element can name an effect ZCap has no rule for.  Egress sits at the outer
# edge of `middle`, above every command and effect filter, and decides each
# effectful element as it arrives — document-borne ones a second time
# (idempotent), synthesized ones for the first time.
#
# The effect kinds are the closed-world statement of what the machine acts
# on: command/exec/spawn/signal/sandbox (process), net/lb/netpolicy
# (network), ai (spend), ucc (money), sec (crypto), storage (bitcache).
# Anything not listed is data and passes untouched.
#
# Grant grammar (identical to the ui: gate, see Amin::Filter::Authority):
#
#   *                    every effect kind
#   command              any <amin:command>
#   command:bash         only that command name
#   exec:hello           only that named exec
#   net:vpc-a            only that vpc
#   ai:chat              only that ai element kind
#   sandbox              sandbox has no qualifier (bare or * only)
#
# The grant is request data (`egress_grant` to Dispatcher->new/run), never
# spec data; with none declared the gate is inert, and an explicitly empty
# grant seals the stream: every effect is refused.  Binding the grant to the
# verified token scope is §5.4's `permissions` work (token v2); until then a
# host that wants server-to-server enforcement passes the grant explicitly.
#
# A refusal drops that subtree, emits amin:status rc="-5121"
# exit_kind="out_of_grant" in its place, and seals the stream (nothing later
# is projected, the open elements still close).

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::Authority';

use Amin qw(NS);

my $AMIN = NS();
my $AI   = 'http://projectamin.org/ns/ai/1';
my $UCC  = 'http://projectamin.org/ns/ucc/1';
my $SEC  = 'http://projectamin.org/ns/sec/1';
my $BC   = 'http://projectamin.org/ns/bc/';

sub domain     { 'egress' }
sub grant_kind { 'egress' }
sub rc         { -5121 }

sub effects {
    state $e = {
        "{$AMIN}command"    => ['command', 'name'],
        "{$AMIN}exec"       => ['exec',    'name'],
        "{$AMIN}spawn"      => ['spawn',   'name'],
        "{$AMIN}signal"     => ['signal',  'target'],
        "{$AMIN}sandbox"    => ['sandbox', undef],
        "{$AMIN}net"        => ['net',     'vpc'],
        "{$AMIN}lb"         => ['net',     'vpc'],
        "{$AMIN}netpolicy"  => ['net',     'vpc'],
        "{$AI}request"      => ['ai',      undef],
        "{$AI}chat"         => ['ai',      undef],
        "{$AI}music"        => ['ai',      undef],
        "{$AI}models"       => ['ai',      undef],
        "{$AI}embed"        => ['ai',      undef],
        "{$AI}query"        => ['ai',      undef],
        "{$UCC}transaction" => ['ucc',     undef],
        "{$UCC}sale"        => ['ucc',     undef],
        "{$UCC}instrument"  => ['ucc',     undef],
        "{$UCC}lc"          => ['ucc',     undef],
        "{$SEC}sealed"      => ['sec',     undef],
        "{$SEC}bundle"      => ['sec',     undef],
        "{$SEC}prekey"      => ['sec',     undef],
        "{$SEC}seal"        => ['sec',     undef],
        "{$BC}object"       => ['storage', undef],
    };
    return $e;
}

sub grant_modes {
    state $m = {
        command => 'exact', exec => 'exact', spawn => 'exact',
        signal  => 'exact', sandbox => 'none', net => 'exact',
        ai      => 'local', ucc  => 'local',  sec => 'local',
        storage => 'local',
    };
    return $m;
}

1;
