#!/usr/bin/env perl
# t/85-full-spec-gates.t — both authority gates inside the stock chain.
#
# t/83 and t/84 drive the gates in isolation.  This file runs them where they
# actually live: the bundled machine_spec.xml, with ZCap verifying a real
# token at `begin`, Egress at the outer edge of `middle`, and the ui: fleet at
# `late`.  It pins what the isolated tests cannot: the gates compose with the
# stock filter set, neither takes a false positive on the other's traffic,
# the first violation — in either domain — seals the response, and the
# verified token's permissions — not a host `grant` — are authoritative.
use v5.38; use warnings; use utf8;
use Test2::V0;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../perl-lib';

use Amin::Machine::Dispatcher;
use Amin::Machine::MachineSpec;
use Amin::Handler::Writer;
use Amin::Log::Standard;

my $AMIN = 'http://projectamin.org/ns/2026/';
my $UI   = 'http://projectamin.org/ns/ui/1';

my $spec = Amin::Machine::MachineSpec->new->spec;

sub make_token (%o) {
    $o{tiers}          //= [qw(shared metal-32c metal-16c metal-96c)];
    $o{zones}          //= [qw(us-east-1 us-west-2 global shared)];
    $o{netpols}        //= [ map "vpc-$_", 'a'..'z' ];
    $o{max_redundancy} //= 255;
    $o{vpc_quota}      //= 0xFFFFFFFF;
    $o{memory_tier}    //= 5;
    $o{tenant_id}      //= 't-test-permissive-00000000';
    $o{ts}             //= 1735689600;
    $o{max_redundancy} = 255 if $o{max_redundancy} > 255;
    require Amin::Test::ZCapSign;
    return Amin::Test::ZCapSign::make_zcap_token(%o);
}

# $token = undef → tokenless profile (no <amin:zcap>, as an AXA HTML fragment)
sub profile_xml ($inner, $token = undef) {
    my $z = defined $token ? qq{<amin:zcap amin:token="$token"/>} : '';
    qq{<?xml version="1.0"?><amin:profile xmlns:amin="$AMIN" xmlns:ui="$UI">}
  . "$z$inner</amin:profile>";
}

sub run_stock ($xml, $grant = undef) {
    my $w = Amin::Handler::Writer->new(indent => 0);
    my $out = Amin::Machine::Dispatcher->run(
        mode         => 'render',
        machine_spec => $spec,
        Handler      => $w,
        Log          => Amin::Log::Standard->new(stderr => 0),
        ui_os        => 'html',
        (defined $grant ? (grant => $grant) : ()),
        source_xml   => $xml,
    );
    return $out // '';
}

# ── the ui gate composes with the stock late fleet ───────────────────────
{
    # one shared grant vocabulary: ui swap + egress command
    my $tok = make_token(permissions => ['swap:activity-lane', 'command']);
    my $xml = profile_xml(<<'XML', $tok);
  <ui:card>
    <ui:text>before</ui:text>
    <ui:swap for="activity-lane" mode="append"><ui:text>live</ui:text></ui:swap>
    <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
    <ui:text>after</ui:text>
  </ui:card>
XML
    # the host grant names settings-panel, but the verified token is
    # authoritative and excludes it
    my $out = run_stock($xml, 'swap:activity-lane swap:settings-panel');
    my @tpl = $out =~ /<template[^>]*data-axa-swap="([^"]*)"/g;
    is \@tpl, ['activity-lane'],
        'stock chain: the in-grant swap is projected through the html fleet';
    like $out, qr/amin:rc="-5201"/, '... the out-of-grant swap is refused in place';
    like $out, qr/exit_kind="out_of_grant"/, '... as out_of_grant';
    like $out, qr/before/, '... content before the refusal arrives';
    unlike $out, qr/hijack|after/, '... and the seal drops everything after it';
    unlike $out, qr/amin:rc="-5121"/, '... with no egress refusal on a presentation-only profile';
}

# ── the egress gate composes with ZCap and the command fleet ─────────────
{
    my $tok = make_token(permissions => ['command:echo', 'swap:activity-lane']);
    my $xml = profile_xml(
        '<amin:command name="echo"><amin:param name="text">hi</amin:param></amin:command>',
        $tok);

    my $allowed = run_stock($xml, 'command:bash');
    like $allowed, qr/channel="argv">\s*echo hi/, 'stock chain: the in-grant command runs';
    like $allowed, qr/amin:kind="dryrun"/, '... and reports its result';
    unlike $allowed, qr/amin:rc="-5121"/, '... with no refusal';
    unlike $allowed, qr/amin:rc="-5201"/, '... and no ui refusal on a command-only profile';

    my $denied = run_stock(
        profile_xml('<amin:command name="bash"><amin:param name="text">rm -rf /</amin:param></amin:command>', $tok),
        'command:bash');
    like $denied, qr/amin:rc="-5121"/, 'stock chain: an out-of-grant command is refused';
    like $denied, qr/amin:exit_kind="out_of_grant"/, '... as out_of_grant';
    unlike $denied, qr/channel="argv"/, '... and the command filter never ran';
    unlike $denied, qr/amin:rc="-5201"/, '... with no ui refusal invented';
}

# ── tokenless: the host's single `grant` drives both domains ──────────────
{
    my $xml = profile_xml(<<'XML');
  <ui:card>
    <ui:text>before</ui:text>
    <ui:swap for="activity-lane" mode="append"><ui:text>live</ui:text></ui:swap>
    <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
  </ui:card>
XML
    my $out = run_stock($xml, 'swap:activity-lane command');
    my @tpl = $out =~ /<template[^>]*data-axa-swap="([^"]*)"/g;
    is \@tpl, ['activity-lane'], 'tokenless: the single host grant allows the named swap';
    like $out, qr/amin:rc="-5201"/, '... and refuses the other in the same grant vocabulary';
    unlike $out, qr/hijack/, '... dropping the refused content';
    unlike $out, qr/\[.*unknown capability/, '... the foreign domain term is not an error';
}

# ── a legacy v1 token verifies but grants nothing (read-only seal) ────────
{
    my $tok = make_token(v1 => 1, permissions => ['swap:activity-lane', 'command']);
    my $xml = profile_xml(<<'XML', $tok);
  <ui:swap for="activity-lane" mode="append"><ui:text>hijack</ui:text></ui:swap>
XML
    my $out = run_stock($xml, '*');
    like $out, qr/amin:rc="-5201"/,
        'v1 token grants nothing even when the host grant is wildcard';
    unlike $out, qr/hijack/, '... the swap is refused';
}

# ── the first violation, in either domain, seals the response ────────────
{
    my $tok = make_token(permissions => ['swap:activity-lane', 'command:echo']);
    my $ui_first = profile_xml(<<'XML', $tok);
  <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
  <amin:command name="bash"><amin:param name="text">rm -rf /</amin:param></amin:command>
XML
    my $out = run_stock($ui_first);
    is scalar(() = $out =~ /amin:rc="-5201"/g), 1, 'ui violation first: one ui refusal';
    is scalar(() = $out =~ /amin:rc="-5121"/g), 0, '... the later command is never reached';
    unlike $out, qr/channel="argv"/, '... so nothing runs';
    unlike $out, qr/hijack/, '... and nothing is presented';

    my $egress_first = profile_xml(<<'XML', $tok);
  <amin:command name="bash"><amin:param name="text">rm -rf /</amin:param></amin:command>
  <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
XML
    my $out2 = run_stock($egress_first);
    is scalar(() = $out2 =~ /amin:rc="-5121"/g), 1, 'egress violation first: one egress refusal';
    unlike $out2, qr/channel="argv"/, '... nothing runs';
    unlike $out2, qr/hijack/, '... and the sealed stream presents nothing after it';
}

done_testing;
