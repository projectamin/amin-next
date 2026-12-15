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
# on: command/exec/spawn/signal/sandbox (process), net/lb/netpolicy and the
# proxy request/backend (network), ai (spend), ucc (money), sec (crypto),
# storage (bitcache), and the data-plane vocabulary vol/mount/migrate/
# secret/autoscale/rc.  Anything not listed is data and passes untouched.
#
# Grant grammar (identical to the ui: gate, see Amin::Filter::Authority):
#
#   *                    every effect kind
#   command              any <amin:command>
#   command:bash         only that command name
#   exec:hello           only that named exec
#   spawn:job-7          only that job (id, else spawn_id, else name — what
#                        Spawn registers; name is never a stand-in while an
#                        id/spawn_id is what the registry will use)
#   signal:job-7         only that target (target, id, spawn_id or pid)
#   net:vpc-a            only that vpc
#   proxy:api.example    only requests routed to that host (any case)
#   ai:chat              only that ai element kind
#   sandbox              sandbox has no qualifier (bare or * only)
#
# The grant is request data (`grant` to Dispatcher->new/run, shared with the
# ui: gate — each domain ignores the other's capabilities), never spec data.
# A verified ZCap v2 token's `permissions` replace it and are authoritative;
# a verified v1 token (or v2 with no permissions) activates the gate empty and
# seals the stream.  With no verified token, the host `grant` applies; with
# neither declared the gate is inert, and an explicitly empty grant seals the
# stream: every effect is refused.
#
# A refusal drops that subtree, emits amin:status rc="-5121"
# exit_kind="out_of_grant" in its place, and seals the stream (nothing later
# is projected, the open elements still close).

use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::Filter::Authority';

use Amin qw(NS);

my $AMIN  = NS();
my $AI    = 'http://projectamin.org/ns/ai/1';
my $UCC   = 'http://projectamin.org/ns/ucc/1';
my $SEC   = 'http://projectamin.org/ns/sec/1';
my $BC    = 'http://projectamin.org/ns/bc/';
my $PROXY = 'http://projectamin.org/ns/proxy/1';

sub domain     { 'egress' }
sub grant_kind { 'egress' }
sub rc         { -5121 }

sub effects {
    state $e = {
        "{$AMIN}command"    => ['command', 'name'],
        "{$AMIN}exec"       => ['exec',    'name'],
        # Identity order mirrors what the consuming filter reads: Spawn
        # registers the job under id // spawn_id and treats name as the human
        # label, so name is offered only when neither is present — otherwise
        # a granted name could admit an element the registry files under an
        # ungranted id.  Signal tries target, id, spawn_id, pid in that order.
        "{$AMIN}spawn"      => ['spawn',   [qw(id spawn_id name)]],
        "{$AMIN}signal"     => ['signal',  [qw(target id spawn_id pid)]],
        "{$AMIN}sandbox"    => ['sandbox', undef],
        "{$AMIN}net"        => ['net',     'vpc'],
        "{$AMIN}lb"         => ['net',     'vpc'],
        "{$AMIN}netpolicy"  => ['net',     'vpc'],
        # Proxy routing is outbound server-to-server I/O: the document (or an
        # upstream filter) asks for a host, and Proxy::Route (begin, above
        # this gate) emits the dial decision.  Both carry the requested host,
        # so one `proxy:<host>` token covers the request and its backends.
        "{$AMIN}request"    => ['proxy',   'host'],
        "{$PROXY}backend"   => ['proxy',   'host'],
        # ProfileValidator's data-plane vocabulary.  vol/mount/migrate/
        # secret/autoscale/rc have no filter today; they are listed so the
        # gate's closed world matches the declared one the day one lands.
        "{$AMIN}vol"        => ['vol',       undef],
        "{$AMIN}mount"      => ['mount',     undef],
        "{$AMIN}migrate"    => ['migrate',   undef],
        "{$AMIN}secret"     => ['secret',    undef],
        "{$AMIN}autoscale"  => ['autoscale', undef],
        "{$AMIN}rc"         => ['rc',        undef],
        # The <amin:bitcache> command stores/fetches content-addressed
        # objects — the same effect as a bc:object element.
        "{$AMIN}bitcache"   => ['storage',   undef],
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
        proxy   => 'host',
        vol => 'none', mount => 'none', migrate => 'none',
        secret => 'none', autoscale => 'none', rc => 'none',
        ai      => 'local', ucc  => 'local',  sec => 'local',
        storage => 'local',
    };
    return $m;
}

Amin::Filter::Authority->register_capabilities(keys %{ __PACKAGE__->grant_modes });

1;
