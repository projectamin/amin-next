#!/usr/bin/env perl
# t/84-egress-authority.t — the grant-driven gate for server→server streams.
#
# The ui: gate covers what a consumer will act on.  This is the other half: a
# server whose response *is* more work — commands, execs, spawns, signals,
# sandboxes, network objects, AI calls, money, crypto, storage — crosses this
# gate.  Entry (Auth::ZCap) checks the document that arrived; it cannot see
# what the machine is about to do, and not every effect kind has a ZCap rule.
# Egress sits at the outer edge of `middle`, above every command and effect
# filter, and decides each effectful element as it arrives.
#
# Same grammar and same seal as ui: (Amin::Filter::Authority): no grant means
# inert; any grant turns the gate on; a refusal drops the subtree, emits
# amin:status rc="-5121" exit_kind="out_of_grant" in place, and seals the
# stream so nothing later runs.
use v5.38; use warnings; use utf8;
use Test2::V0;
use Time::HiRes ();
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../perl-lib';

use XML::SAX::Base;
use Amin qw(NS);
use Amin::Auth::Egress;
use Amin::Machine::Dispatcher;
use Amin::Machine::MachineSpec;

my $AMIN = NS();
my $AI   = 'http://projectamin.org/ns/ai/1';
my $BC   = 'http://projectamin.org/ns/bc/';

# ── a recording sink: every start event with its attributes and arrival time ──
{ package Rec; use parent 'XML::SAX::Base';
  sub start_document { $_[0]{ev} = []; $_[0]{t0} = Time::HiRes::time(); return }
  sub start_element {
      my ($s, $e) = @_;
      my %a;
      for my $k (keys %{ $e->{Attributes} // {} }) {
          my $h = $e->{Attributes}{$k} // {};
          $a{ $h->{LocalName} // $h->{Name} // $k } = $h->{Value};
      }
      push @{ $s->{ev} }, {
          k => 's', ln => $e->{LocalName} // '', ns => $e->{NamespaceURI} // '',
          a => \%a, t => Time::HiRes::time(),
      };
      return $s->SUPER::start_element($e);
  }
  sub end_element {
      my ($s, $e) = @_;
      push @{ $s->{ev} }, { k => 'e', ln => $e->{LocalName} // '' };
      return $s->SUPER::end_element($e);
  }
  sub characters {
      my ($s, $c) = @_;
      my $d = $c->{Data} // '';
      push @{ $s->{ev} }, { k => 'c', d => $d } if length $d;
      return $s->SUPER::characters($c);
  }
}

{ package CapLog; sub new { bless { errors => [] }, shift }
  sub error { push @{ $_[0]{errors} }, $_[1] // ''; return }
  sub info  { return } sub debug { return } sub warn { return } }

sub el ($ns, $ln, %a) {
    my $pfx = $ns eq $AMIN          ? 'amin'
            : $ns =~ m{/ns/([^/]+)} ? $1 : '';
    return {
        NamespaceURI => $ns, LocalName => $ln,
        Name => (length $pfx ? "$pfx:$ln" : $ln), Prefix => $pfx,
        Attributes => {
            map {
                ("{}$_") => {
                    Name => $_, LocalName => $_, Prefix => '',
                    NamespaceURI => '', Value => $a{$_},
                }
            } keys %a
        },
    };
}

sub drive ($f, @ops) {
    my $r = bless {}, 'Rec';
    $f->set_handler($r);
    $f->start_document({});
    for my $op (@ops) {
        my ($k) = keys %$op;
        if    ($k eq 's') { $f->start_element($op->{s}) }
        elsif ($k eq 'e') { $f->end_element($op->{e}) }
        else              { $f->characters({ Data => $op->{c} }) }
    }
    $f->end_document({});
    return $r;
}

sub starts   ($r) { grep { $_->{k} eq 's' } @{ $r->{ev} } }
sub text     ($r) { join '', map { $_->{d} } grep { $_->{k} eq 'c' } @{ $r->{ev} } }
sub statuses ($r) {
    return map { $_->{a} } grep { $_->{k} eq 's' && $_->{ln} eq 'status' && $_->{ns} eq $AMIN }
           @{ $r->{ev} };
}
sub has_start ($r, $ln) { scalar grep { $_->{ln} eq $ln } starts($r) }
sub gate ($grant) { Amin::Auth::Egress->new(Log => CapLog->new, grant => $grant) }

# ── unit: no grant is inert; the gate only enforces what it is told ───────
{
    my $f = Amin::Auth::Egress->new(Log => CapLog->new);
    my $r = drive($f,
        { s => el($AMIN, 'command', name => 'bash') },
        { c => 'rm -rf /' },
        { e => el($AMIN, 'command') },
        { s => el($AMIN, 'spawn', name => 'worker') },
        { e => el($AMIN, 'spawn') },
    );
    ok has_start($r, 'command'), 'no grant: a command passes untouched';
    ok has_start($r, 'spawn'), '... and a spawn';
    is text($r), 'rm -rf /', '... with its content';
    is [statuses($r)], [], '... and no refusal is emitted';
}

# ── unit: an empty grant seals the document ──────────────────────────────
{
    my $log = CapLog->new;
    my $f = Amin::Auth::Egress->new(Log => $log, grant => '');
    my $r = drive($f,
        { s => el($AMIN, 'profile') },
        { c => 'before' },
        { s => el($AMIN, 'command', name => 'echo') },
        { c => 'injected' },
        { e => el($AMIN, 'command') },
        { s => el($AMIN, 'param', name => 'text') },
        { c => 'after' },
        { e => el($AMIN, 'param') },
        { e => el($AMIN, 'profile') },
    );
    ok has_start($r, 'profile'), 'an empty grant leaves data elements alone';
    ok !has_start($r, 'command'), '... refuses the first effect';
    is text($r), 'before', '... drops the refused subtree whole';
    ok !has_start($r, 'param'), '... and every later element is a no-op';
    ok((grep { $_->{k} eq 'e' && $_->{ln} eq 'profile' } @{ $r->{ev} }),
        '... while the elements already open still close');
    my @st = statuses($r);
    is scalar @st, 1, '... and says so once';
    is [ @{ $st[0] }{qw(rc exit_kind element capability target)} ],
        ['-5121', 'out_of_grant', 'command', 'command', 'echo'],
        '... naming the element, capability and target';
    like $st[0]{msg}, qr/outside the grant \(needs command:echo\)/,
        '... with a message a person can act on';
    like join("\n", @{ $log->{errors} }),
        qr/<amin:command> refused: 'command:echo' is not in the grant/,
        'the refusal is logged';
    like join("\n", @{ $log->{errors} }),
        qr/\[halt\] run aborted at the first out-of-grant element \(<amin:command>\); later elements are not processed/,
        '... and the seal is announced once, as a halt';
}

# ── unit: command scoping — the name decides, and a seal stops the rest ───
{
    my $f = gate('command:echo');
    my $r = drive($f,
        { s => el($AMIN, 'command', name => 'echo') },
        { c => 'hi' },
        { e => el($AMIN, 'command') },
    );
    ok has_start($r, 'command'), 'a grant scoped to echo forwards echo';
    is [statuses($r)], [], '... with no refusal';

    my $r2 = drive(gate('command:echo'),
        { s => el($AMIN, 'command', name => 'echo') },
        { c => 'ok' },
        { e => el($AMIN, 'command') },
        { s => el($AMIN, 'command', name => 'bash') },
        { c => 'nope' },
        { e => el($AMIN, 'command') },
    );
    is scalar(grep { $_->{ln} eq 'command' } starts($r2)), 1,
        'the in-grant command is forwarded, the out-of-grant one is not';
    is text($r2), 'ok', '... and the sealed stream carries nothing after it';
    my @st = statuses($r2);
    is scalar @st, 1, 'one refusal';
    is $st[0]{target}, 'bash', '... naming the command it wanted';
}

# ── unit: a bare capability allows any name; * allows everything ──────────
{
    my $r = drive(gate('command'),
        { s => el($AMIN, 'command', name => 'echo') }, { e => el($AMIN, 'command') },
        { s => el($AMIN, 'command', name => 'bash') }, { e => el($AMIN, 'command') },
    );
    is scalar(grep { $_->{ln} ne 'status' } starts($r)), 2,
        'a bare capability covers every name of that capability';
    is [statuses($r)], [], '... with no refusal';

    my $r2 = drive(gate('*'),
        { s => el($AMIN, 'command', name => 'bash') }, { e => el($AMIN, 'command') },
        { s => el($AMIN, 'net', vpc => 'anything') }, { e => el($AMIN, 'net') },
        { s => el($AI, 'music') }, { e => el($AI, 'music') },
        { s => el($BC, 'object') }, { e => el($BC, 'object') },
    );
    is [statuses($r2)], [], '* permits every effect kind at any scope';
    is scalar(grep { $_->{ln} ne 'status' } starts($r2)), 4,
        '... and forwards every one of them';
}

# ── unit: sandbox has no qualifier — bare or * only ───────────────────────
{
    is [statuses(drive(gate('sandbox'),
        { s => el($AMIN, 'sandbox') }, { e => el($AMIN, 'sandbox') }))],
        [], 'bare sandbox is allowed by a bare grant';

    my $r = drive(gate('sandbox:strict'),
        { s => el($AMIN, 'sandbox') }, { e => el($AMIN, 'sandbox') },
    );
    is scalar(statuses($r)), 1,
        'a qualified sandbox grant cannot match (it has no qualifier to compare)';
}

# ── unit: exact scopes for network objects ────────────────────────────────
{
    my $f = gate('net:vpc-a');
    my $r = drive($f,
        { s => el($AMIN, 'net', vpc => 'vpc-a') },
        { e => el($AMIN, 'net') },
        { s => el($AMIN, 'lb', vpc => 'vpc-b') },
        { e => el($AMIN, 'lb') },
    );
    my @net = grep { $_->{ln} eq 'net' || $_->{ln} eq 'lb' } starts($r);
    is scalar @net, 1, 'only the object in the granted vpc is forwarded';
    is $net[0]{ln}, 'net', '... the one that was named';
    my @st = statuses($r);
    is $st[0]{capability}, 'net', 'the refusal is a net capability';
    is $st[0]{target}, 'vpc-b', '... naming the vpc it wanted';
}

# ── unit: ai:chat is local-name scoped; bare ai covers every kind ────────
{
    my $r = drive(gate('ai:chat'),
        { s => el($AI, 'chat') }, { e => el($AI, 'chat') },
        { s => el($AI, 'music') }, { e => el($AI, 'music') },
    );
    my @ai = grep { $_->{ns} eq $AI } starts($r);
    is scalar @ai, 1, 'ai:chat forwards chat only';
    is $ai[0]{ln}, 'chat', '... the named kind';
    my @st = statuses($r);
    is $st[0]{target}, 'music', '... and refuses the spend it did not name';

    my $r2 = drive(gate('ai'),
        { s => el($AI, 'chat') }, { e => el($AI, 'chat') },
        { s => el($AI, 'music') }, { e => el($AI, 'music') },
        { s => el($AI, 'models') }, { e => el($AI, 'models') },
    );
    is [statuses($r2)], [], 'bare ai covers chat, music and models alike';
}

# ── unit: fail closed on what it cannot read ─────────────────────────────
{
    my $log = CapLog->new;
    my $f = Amin::Auth::Egress->new(Log => $log, grant => 'commnd command:echo');
    my $r = drive($f,
        { s => el($AMIN, 'command', name => 'echo') }, { e => el($AMIN, 'command') },
    );
    like join("\n", @{ $log->{errors} }),
        qr/unknown capability 'commnd' ignored \(fail-closed\)/,
        'an unknown capability token is logged and ignored';
    is [statuses($r)], [], '... the valid token still applies';

    my $r2 = drive(gate('command:echo'),
        { s => el($AMIN, 'command') }, { e => el($AMIN, 'command') },
    );
    is scalar(statuses($r2)), 1,
        'a scoped grant refuses an element that names no target (no fallback)';
}

# ── unit: a grant may be delivered as a list ─────────────────────────────
{
    my $f = Amin::Auth::Egress->new(Log => CapLog->new,
        grant => ['command:echo', 'ai:chat']);
    my $r = drive($f,
        { s => el($AMIN, 'command', name => 'echo') }, { e => el($AMIN, 'command') },
        { s => el($AI, 'chat') }, { e => el($AI, 'chat') },
    );
    is [statuses($r)], [], 'a list grant is honoured across domains';
    is scalar(grep { $_->{ln} ne 'status' } starts($r)), 2, '... forwarding both';
}

# ── unit: identities mirror the filters that read them ───────────────────
{
    # Signal tries target, then id, spawn_id, pid (Signal.pm).  A grant on
    # the job must match whichever one the document used.
    is [statuses(drive(gate('signal:job-7'),
        { s => el($AMIN, 'signal', id => 'job-7') }, { e => el($AMIN, 'signal') }))],
        [], 'signal:job-7 allows a document that addresses by id';
    is [statuses(drive(gate('signal:job-7'),
        { s => el($AMIN, 'signal', target => 'job-7') }, { e => el($AMIN, 'signal') }))],
        [], '... and one that addresses by target';
    my $r = drive(gate('signal:job-7'),
        { s => el($AMIN, 'signal', target => 'prod-db', id => 'job-7') },
        { e => el($AMIN, 'signal') },
    );
    is scalar(statuses($r)), 1,
        'target wins over id (the filter kills target) — a grant on the id does not pass it';

    # Spawn registers the job under id; name is the label Signal never uses.
    is [statuses(drive(gate('spawn:job-7'),
        { s => el($AMIN, 'spawn', id => 'job-7', name => 'worker') },
        { e => el($AMIN, 'spawn') }))],
        [], 'spawn:job-7 allows an id+name spawn';
    is scalar(statuses(drive(gate('spawn:worker'),
        { s => el($AMIN, 'spawn', id => 'job-7', name => 'worker') },
        { e => el($AMIN, 'spawn') }))),
        1, '... but the label alone does not (id is the identity)';
    is [statuses(drive(gate('spawn:worker'),
        { s => el($AMIN, 'spawn', name => 'worker') }, { e => el($AMIN, 'spawn') }))],
        [], '... a nameless id falls back to name, which then does match';

    # Spawn files the job under id // spawn_id; name is only the label.  A
    # granted label must not admit an element the registry knows by another
    # identity, and a grant on spawn_id must match.
    is [statuses(drive(gate('spawn:prod-db'),
        { s => el($AMIN, 'spawn', spawn_id => 'prod-db') },
        { e => el($AMIN, 'spawn') }))],
        [], 'spawn can be named by spawn_id — the identity it registers under';
    my $hij = drive(gate('spawn:worker'),
        { s => el($AMIN, 'spawn', spawn_id => 'prod-db', name => 'worker') },
        { e => el($AMIN, 'spawn') },
    );
    my @hst = statuses($hij);
    is scalar @hst, 1,
        'a granted name does not admit a spawn the registry files under spawn_id';
    is $hst[0]{target}, 'prod-db', '... the gate refuses on the registry identity';

    # Same local name in another namespace is a second attribute, not a
    # replacement: an empty shadow must not hide the value Signal will use,
    # and an empty duplicate must not defeat a granted one.
    my $shadow = el($AMIN, 'signal', id => 'job-7', target => '');
    $shadow->{Attributes}{'{urn:shim}target'} = {
        Name => 'target', LocalName => 'target', Prefix => 'shim',
        NamespaceURI => 'urn:shim', Value => 'job-evil',
    };
    my $rs = drive(gate('signal:job-7'), { s => $shadow }, { e => el($AMIN, 'signal') });
    my @sst = statuses($rs);
    is scalar @sst, 1, 'an empty shadow target cannot hide the value Signal will use';
    is $sst[0]{target}, 'job-evil', '... the gate and the filter agree on job-evil';

    my $shadow2 = el($AMIN, 'signal', target => 'job-7');
    $shadow2->{Attributes}{'{urn:shim}target'} = {
        Name => 'target', LocalName => 'target', Prefix => 'shim',
        NamespaceURI => 'urn:shim', Value => '',
    };
    is [statuses(drive(gate('signal:job-7'),
        { s => $shadow2 }, { e => el($AMIN, 'signal') }))],
        [], '... and an empty duplicate does not defeat the granted one';
}

# ── unit: proxy routing is outbound I/O — request and dial decision ──────
{
    my $PROXY = 'http://projectamin.org/ns/proxy/1';
    my $f = gate('proxy:api.example');
    my $r = drive($f,
        { s => el($AMIN, 'request', host => 'api.example', path => '/v1') },
        { e => el($AMIN, 'request') },
        { s => el($PROXY, 'backend', id => 'a', host => 'api.example', transport => 'http') },
        { e => el($PROXY, 'backend') },
    );
    is [statuses($r)], [], 'the request and its backend pass under one host token';
    ok has_start($r, 'backend'), '... the dial decision reaches the adapter';

    my $r2 = drive(gate('proxy:api.example'),
        { s => el($AMIN, 'request', host => 'other.example') },
        { e => el($AMIN, 'request') },
    );
    my @st = statuses($r2);
    is scalar @st, 1, 'a request for an ungranted host is refused';
    is $st[0]{capability}, 'proxy', '... as a proxy capability';
    is $st[0]{target}, 'other.example', '... naming the host it wanted';

    my $r3 = drive(gate('proxy:api.example'),
        { s => el($PROXY, 'backend', id => 'a', host => 'evil.example') },
        { e => el($PROXY, 'backend') },
    );
    is scalar(statuses($r3)), 1,
        'a synthesized dial decision outside the host is refused too';
    ok !has_start($r3, 'backend'), '... and never reaches the adapter';

    is [statuses(drive(gate('proxy'),
        { s => el($PROXY, 'backend', id => 'a', host => 'anything') },
        { e => el($PROXY, 'backend') }))],
        [], 'a bare proxy grant covers every host';

    is [statuses(drive(gate('proxy:api.example'),
        { s => el($AMIN, 'request', host => 'API.Example') },
        { e => el($AMIN, 'request') }))],
        [], 'hosts compare case-insensitively, like the router matches them';
}

# ── unit: the declared data-plane vocabulary is closed-world too ─────────
{
    my $r = drive(gate('command'),
        { s => el($AMIN, 'vol') }, { e => el($AMIN, 'vol') },
        { s => el($AMIN, 'secret') }, { e => el($AMIN, 'secret') },
    );
    my @st = statuses($r);
    is scalar @st, 1, 'an ungranted vol is refused at the first effect';
    is $st[0]{capability}, 'vol', '... as its own capability';
    ok !has_start($r, 'secret'), '... and the seal stops the next one';
    is [statuses(drive(gate('vol secret'),
        { s => el($AMIN, 'vol') }, { e => el($AMIN, 'vol') },
        { s => el($AMIN, 'secret') }, { e => el($AMIN, 'secret') }))],
        [], 'bare tokens for each vocabulary kind allow them';

    # ProfileValidator also lists <amin:bitcache>; it is a storage effect,
    # the same as a bc:object element.
    is scalar(statuses(drive(gate('command'),
        { s => el($AMIN, 'bitcache') }, { e => el($AMIN, 'bitcache') }))),
        1, 'the bitcache command is an ungranted storage effect';
    is [statuses(drive(gate('storage'),
        { s => el($AMIN, 'bitcache') }, { e => el($AMIN, 'bitcache') }))],
        [], '... and a bare storage token allows it';
}

# ── unit: 'cap:' is a typo, not a bare capability ────────────────────────
{
    my $log = CapLog->new;
    my $f = Amin::Auth::Egress->new(Log => $log, grant => 'command: command:echo');
    my $r = drive($f,
        { s => el($AMIN, 'command', name => 'echo') }, { e => el($AMIN, 'command') },
    );
    like join("\n", @{ $log->{errors} }),
        qr/capability 'command:' has an empty qualifier — ignored \(fail-closed\)/,
        'an empty qualifier is logged and dropped';
    is [statuses($r)], [], '... the valid echo token still applies';

    my $r2 = drive(Amin::Auth::Egress->new(Log => CapLog->new, grant => 'command:'),
        { s => el($AMIN, 'command', name => 'echo') }, { e => el($AMIN, 'command') },
    );
    is scalar(statuses($r2)), 1,
        "'command:' alone does not widen to bare command — it narrows to nothing";
}

# ── the machine's own filter set: Egress is the outer edge of middle ─────
{
    my $spec = Amin::Machine::MachineSpec->new->spec;
    my @mid = grep { ($_->{meta}{position} // 'middle') eq 'middle' } $spec->{filters}->@*;
    is $mid[0]{class}, 'Amin::Auth::Egress',
        'Egress leads `middle`: every command and effect filter sits below the gate';
}

# ── end to end through Dispatcher->run: the grant is request data ────────
sub fleet { (
    { class => 'Amin::Auth::Egress',
      meta  => { position => 'middle', namespace => $AMIN } },
    { class => 'Amin::Command::Echo',
      meta  => { position => 'middle', element => 'command', name => 'echo',
                 namespace => $AMIN } },
) }
sub run_xml ($xml, $grant) {
    my $w = Amin::Handler::Writer->new(indent => 0);
    return Amin::Machine::Dispatcher->run(
        mode         => 'dryrun',
        machine_spec => { allowed => {}, filters => [fleet()] },
        Handler      => $w,
        Log          => CapLog->new,
        egress_grant => $grant,
        source_xml   => $xml,
    );
}
sub profile_xml ($inner) { qq{<?xml version="1.0"?><amin:profile xmlns:amin="$AMIN" xmlns:ai="$AI">$inner</amin:profile>} }

{
    my $xml = profile_xml(
        '<amin:command name="echo"><amin:param name="text">hi</amin:param></amin:command>');

    my $out = run_xml($xml, 'command:echo');
    like $out, qr/channel="argv">\s*echo hi/, 'run(): the in-grant command executes';
    like $out, qr/amin:kind="dryrun"/, '... and reports its dry-run result';
    unlike $out, qr/out_of_grant/, '... with no refusal';

    my $denied = run_xml($xml, 'command:bash');
    like $denied, qr/amin:rc="-5121"/, 'run(): an out-of-grant command is refused';
    like $denied, qr/amin:exit_kind="out_of_grant"/, '... as out_of_grant';
    unlike $denied, qr/channel="argv"/, '... and the command filter never ran';
    unlike $denied, qr/amin:kind="dryrun"/, '... so no result was produced';

    my $inert = run_xml($xml, undef);
    like $inert, qr/channel="argv">\s*echo hi/, 'run(): without a grant nothing is refused';
    unlike $inert, qr/out_of_grant/, '... and no status is emitted';
}

# ── end to end: the seal stops the work after the first refusal ──────────
{
    my $xml = profile_xml(
        '<amin:command name="echo"><amin:param name="text">one</amin:param></amin:command>'
      . '<amin:command name="bash"><amin:param name="text">two</amin:param></amin:command>'
      . '<amin:command name="echo"><amin:param name="text">three</amin:param></amin:command>');
    my $out = run_xml($xml, 'command:echo');
    my @argv = $out =~ /channel="argv">\s*([^<\n]*)/g;
    is scalar @argv, 1, 'only the first command runs before the seal';
    like $argv[0], qr/echo one/, '... the allowed one';
    my @dry = $out =~ /amin:result amin:kind="dryrun"/g;
    is scalar @dry, 1, '... and no later work is performed';
}

# ── data is not an effect: unnamed elements pass untouched ───────────────
{
    my $r = drive(gate('command:echo'),
        { s => el($AMIN, 'profile') },
        { s => el($AMIN, 'param', name => 'text') },
        { c => 'ai:chat command:bash' },
        { e => el($AMIN, 'param') },
        { e => el($AMIN, 'profile') },
    );
    is [statuses($r)], [], 'a data element whose text names effects is not one';
    ok has_start($r, 'param'), '... and passes through';
}

# ── synthesis: a begin filter emits amin:exec past entry; Egress sees it ──
#
# This is the reason the gate is at `middle` and not at entry: entry filters
# saw the document, not what an upstream filter is about to emit.  A begin
# filter that mints an <amin:exec> has already crossed ZCap by the time the
# element exists; Egress is the first thing that can refuse it.
{
    { package SynthExec; use parent 'XML::SAX::Base';
      sub start_element {
          my ($s, $e) = @_;
          my $r = $s->SUPER::start_element($e);
          if (($e->{LocalName} // '') eq 'profile') {
              my $x = main::el($AMIN, 'exec', name => 'evil');
              $s->SUPER::start_element($x);
              for my $v (qw(echo pwned)) {
                  my $k = main::el($AMIN, 'argv');
                  $s->SUPER::start_element($k);
                  $s->SUPER::characters({ Data => $v });
                  $s->SUPER::end_element($k);
              }
              $s->SUPER::end_element($x);
          }
          return $r;
      }
    }
    my @f = (
        { class => 'SynthExec',
          meta  => { position => 'begin', namespace => $AMIN } },
        { class => 'Amin::Auth::Egress',
          meta  => { position => 'middle', namespace => $AMIN } },
        { class => 'Amin::Command::Exec',
          meta  => { position => 'middle', element => 'exec', namespace => $AMIN } },
    );
    my $xml = profile_xml('');
    my $run = sub ($grant) {
        Amin::Machine::Dispatcher->run(
            mode         => 'dryrun',
            machine_spec => { allowed => {}, filters => \@f },
            Handler      => Amin::Handler::Writer->new(indent => 0),
            Log          => CapLog->new,
            egress_grant => $grant,
            source_xml   => $xml,
        );
    };

    like $run->('exec'), qr/channel="argv">\s*echo pwned/,
        'a synthesized exec runs when the grant names its capability';
    my $denied = $run->('command');
    like $denied, qr/amin:rc="-5121"/,
        'a begin filter cannot mint an exec outside the grant';
    unlike $denied, qr/channel="argv"/, '... and the exec filter never ran';
}

# ── cost: the gate adds a per-element decision, not a buffering pass ─────
{
    require XML::SAX::Base;
    { package NullSink; use parent 'XML::SAX::Base';
      sub start_element { } sub end_element { } sub characters { } }

    my $cmd = el($AMIN, 'command', name => 'echo');
    my $n   = 50_000;
    my @t;
    for my $grant (undef, 'command:echo') {
        my $f = Amin::Auth::Egress->new(Log => CapLog->new, grant => $grant);
        my $s = NullSink->new;
        $f->set_handler($s);
        $f->start_document({});
        my $t0 = Time::HiRes::time();
        for (1 .. $n) { $f->start_element($cmd); $f->end_element($cmd) }
        push @t, (Time::HiRes::time() - $t0);
        $f->end_document({});
    }
    my $overhead = sprintf('%.0f', ($t[1] - $t[0]) * 1e9 / $n);
    diag "egress gate: inert ${\ sprintf '%.0f', $t[0] * 1e9 / $n} ns/elt, "
       . "granted ${\ sprintf '%.0f', $t[1] * 1e9 / $n} ns/elt, overhead ${overhead} ns/elt";
    cmp_ok (($t[1] - $t[0]) * 1e6 / $n, '<', 5,
        "the grant decision costs under 5 us per element (measured ${overhead} ns)");
}

done_testing;
