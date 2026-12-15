#!/usr/bin/env perl
# t/86-token-v2-grant.t — token v2 permissions bound through the gates.
#
# Covers the path from a signed v2 token to an enforced decision:
#   • v2 permissions are signed scope (Rust verifier + Perl parser agree;
#     tampering is bad_sig, trailing bytes are format, v1 still verifies
#     but carries no permissions);
#   • the verified token publishes its permissions to the shared request
#     scope and both authority gates bind to them — authoritative over a
#     host `grant`, empty permission list = read-only seal;
#   • threading via Amin->new(grant => …, zcap_token => …), including a
#     document with no <amin:zcap> element (ZCap verifies the request token
#     at start_document and fails closed);
#   • the AXA HTTP front extracts `x-amin-zcap` / `Authorization: Bearer`
#     and threads the token (and a boot/request grant) into the chain for
#     both buffered and streaming responses.
use v5.38; use warnings; use utf8;
use Test2::V0;
use File::Basename qw(dirname);
use Path::Tiny qw(path);
use MIME::Base64 qw(decode_base64 encode_base64);
use lib dirname(__FILE__) . '/../perl-lib';

use Amin;
use Amin::Machine::Dispatcher;
use Amin::Machine::MachineSpec;
use Amin::Handler::Writer;
use Amin::Log::Standard;
use Amin::Auth::ZCap;
use Amin::Crypto::Verify;
use Amin::Test::ZCapSign;
use Amin::AXA::HTTP;

plan skip_all => 'signed zcap tokens need bctool + libbitcache'
    unless Amin::Test::ZCapSign::zcap_can_sign() && Amin::Auth::ZCap->can_verify;

my $AMIN = 'http://projectamin.org/ns/2026/';
my $UI   = 'http://projectamin.org/ns/ui/1';
my $ROOT = path(dirname(__FILE__))->parent->absolute;
my $APP  = "$ROOT/examples/apps/shop-ui";

sub token (%o) {
    $o{tiers}          //= [qw(shared metal-32c metal-16c)];
    $o{zones}          //= [qw(us-east-1 global shared)];
    $o{netpols}        //= [qw(vpc-a vpc-b)];
    $o{max_redundancy} //= 255;
    $o{vpc_quota}      //= 0xFFFFFFFF;
    $o{memory_tier}    //= 5;
    $o{tenant_id}      //= 't-test-token-v2-000000';
    $o{ts}             //= 1735689600;
    return Amin::Test::ZCapSign::make_zcap_token(%o);
}

# ── 1. v2 wire/scope in the verifier and Perl parser ──────────────────────
{
    my $pair = Amin::Test::ZCapSign::zcap_signer_keypair()
        or die 'no signer keypair';
    my $vk = $pair->{vk_bytes};

    my $v2 = token(permissions => ['navigate', 'command:echo']);
    my $raw = decode_base64($v2);
    is Amin::Crypto::Verify::zcap_verify($raw, [$vk]), 0,
        'v2 token with permissions verifies (C ABI)';
    my $p = Amin::Auth::ZCap->new->_parse_token_fields($raw);
    ok(!$p->{error}, 'Perl parser accepts the v2 token');
    is $p->{v2}, 1, '... flagged as v2';
    is $p->{permissions}, ['navigate', 'command:echo'],
        '... carrying the signed permission list';

    my $bad = $raw;
    substr($bad, -1, 1) = chr(ord(substr($bad, -1, 1)) ^ 0x01);
    is Amin::Crypto::Verify::zcap_verify($bad, [$vk]), -3,
        'tampered permission string breaks the signature';

    my $v1raw = decode_base64(token(v1 => 1, permissions => ['navigate']));
    is Amin::Crypto::Verify::zcap_verify($v1raw, [$vk]), 0,
        'legacy v1 token still verifies';
    my $p1 = Amin::Auth::ZCap->new->_parse_token_fields($v1raw);
    is $p1->{v2}, 0, '... flagged as v1';
    is $p1->{permissions}, [], '... with no permissions (cannot grant)';

    my $trailing = $v1raw . "\x00";
    is Amin::Crypto::Verify::zcap_verify($trailing, [$vk]), -1,
        'trailing byte after a v1 token is a format error';
    is(Amin::Auth::ZCap->new->_parse_token_fields($trailing)->{error}, 'format',
        '... Perl parser agrees on the format error');
}

my $spec = Amin::Machine::MachineSpec->new->spec;

sub doc ($inner) {
    qq{<?xml version="1.0"?><amin:profile xmlns:amin="$AMIN" xmlns:ui="$UI">}
  . "$inner</amin:profile>";
}

sub run_amin (%o) {
    my $w = Amin::Handler::Writer->new(indent => 0);
    my $out = Amin->new(
        Mode                => 'render',
        Handler             => $w,
        Log                 => Amin::Log::Standard->new(stderr => 0),
        machine_spec        => $spec,
        late_filters_enable => { map => 1, ui => 1 },
        ui_os               => 'html',
        (defined $o{grant}      ? (grant      => $o{grant})      : ()),
        (defined $o{zcap_token} ? (zcap_token => $o{zcap_token}) : ()),
    )->parse($o{xml});
    return $out // '';
}

my $SWAPS = <<'XML';
  <ui:card>
    <ui:text>before</ui:text>
    <ui:swap for="activity-lane" mode="append"><ui:text>live</ui:text></ui:swap>
    <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
    <ui:text>after</ui:text>
  </ui:card>
XML

# ── 2. Amin->new threads the token and binds the gates ────────────────────
{
    # No <amin:zcap> element in the document: the request token alone binds.
    my $tok = token(permissions => ['swap:activity-lane', 'command:echo']);
    my $out = run_amin(xml => doc($SWAPS), zcap_token => $tok,
                       grant => 'swap:activity-lane swap:settings-panel');
    my @tpl = $out =~ /<template[^>]*data-axa-swap="([^"]*)"/g;
    is \@tpl, ['activity-lane'],
        'request token permissions bind the UI gate on a document with no zcap element';
    like $out, qr/amin:rc="-5201"/, '... the host grant cannot widen the verified scope';
    unlike $out, qr/hijack|after/, '... refused content and later elements are sealed';
    unlike $out, qr/amin:rc="-5121"/, '... the shared grant does not false-positive egress';

    # v2 with an empty permission list is a valid read-only token.
    my $ro = run_amin(xml => doc($SWAPS), zcap_token => token(permissions => []),
                      grant => '*');
    like $ro, qr/amin:rc="-5201"/, 'v2 empty permissions activate the gate read-only';
    unlike $ro, qr/live|hijack|after/, '... every actionable element is refused';

    # Legacy v1 grants nothing either.
    my $v1 = run_amin(xml => doc($SWAPS), zcap_token => token(v1 => 1),
                      grant => '*');
    like $v1, qr/amin:rc="-5201"/, 'v1 token grants nothing even with a wildcard host grant';
    unlike $v1, qr/live|hijack/, '... the swap is never projected';

    # Tampered token: ZCap rejects at start_document and suppresses the page.
    my $badraw = decode_base64(token(permissions => ['swap:activity-lane']));
    substr($badraw, -1, 1) = chr(ord(substr($badraw, -1, 1)) ^ 0x01);
    my $bad = run_amin(xml => doc($SWAPS),
                       zcap_token => encode_base64($badraw, ''));
    like $bad, qr/amin:rc="-5123"/, 'tampered request token is rejected (bad_sig)';
    like $bad, qr/exit_kind="zcap"/, '... as a zcap document error';
    unlike $bad, qr/before|live|hijack|<ui:card/,
        '... every element is suppressed before reaching the chain';

    # Tokenless stream: the host's single grant drives the gate.
    my $host = run_amin(xml => doc($SWAPS), grant => 'swap:activity-lane command');
    my @htpl = $host =~ /<template[^>]*data-axa-swap="([^"]*)"/g;
    is \@htpl, ['activity-lane'], 'tokenless: host single grant allows the named swap';
    like $host, qr/amin:rc="-5201"/, '... and refuses the rest';
    unlike $host, qr/hijack|after/, '... sealing the response';
}

# ── 3. AXA HTTP front: headers → chain → gates ────────────────────────────
{
    my $ctx = Amin::AXA::HTTP->boot(
        app_dir           => $APP,
        machine_spec_path => "$APP/machine_spec.xml",
    );

    my $get_req = sub ($path, $query = undef, @headers) {
        my %folded;
        $folded{ lc $_->[0] } = $_->[1] for @headers;
        return {
            method  => 'GET',
            path    => $path,
            query   => $query,
            version => '1.1',
            headers => \@headers,
            header  => \%folded,
            host    => 'localhost',
            scheme  => 'http',
            peer    => '127.0.0.1',
            body    => '',
            body_overflow => 0,
        };
    };
    my $call = sub ($r, %o) {
        my $res = Amin::AXA::HTTP->handle($ctx, $r, stream => 0, %o);
        return { status => $res->[0], body => $res->[2] };
    };

    my $plain = $call->($get_req->('/product', 'sku=sku-2', ['Host' => 'localhost']));
    is $plain->{status}, 200, 'GET /product without a token → 200';
    like $plain->{body}, qr/SAX Filter Tee/, '... unauthenticated (gates inert) shows the product';
    like $plain->{body}, qr{<form[^>]*action="/cart"}, '... and its add-to-cart form';

    my $all = $call->($get_req->('/product', 'sku=sku-2',
        ['Host' => 'localhost'], ['X-Amin-Zcap' => token(permissions => ['*'])]));
    is $all->{status}, 200, 'x-amin-zcap broad token → 200';
    like $all->{body}, qr/SAX Filter Tee/, '... broad token renders the product';
    like $all->{body}, qr{<form[^>]*action="/cart"},
        '... and the form action';

    my $narrow = $call->($get_req->('/product', 'sku=sku-2',
        ['Host' => 'localhost'],
        ['Authorization' => 'Bearer ' . token(permissions => ['navigate'])]));
    is $narrow->{status}, 200, 'Authorization Bearer token → 200';
    like $narrow->{body}, qr/SAX Filter Tee/,
        '... navigate-only token projects non-actionable content and navigation';
    unlike $narrow->{body}, qr{<form},
        '... but seals before the out-of-grant form submission';

    my $ro = $call->($get_req->('/product', 'sku=sku-2', ['Host' => 'localhost'],
        ['X-Amin-Zcap' => token(permissions => [])]));
    unlike $ro->{body}, qr/\$24\.50|<form/,
        'empty permission list renders no scene past the first navigation';

    my $badraw = decode_base64(token(permissions => ['*']));
    substr($badraw, -1, 1) = chr(ord(substr($badraw, -1, 1)) ^ 0x01);
    my $bad = $call->($get_req->('/product', 'sku=sku-2', ['Host' => 'localhost'],
        ['X-Amin-Zcap' => encode_base64($badraw, '')]));
    unlike $bad->{body}, qr/SAX Filter Tee|<form|<html/,
        'invalid header token suppresses the whole page (fail-closed)';

    # Tokenless request with a per-request grant on the adapter call.
    my $g = $call->($get_req->('/product', 'sku=sku-2', ['Host' => 'localhost']),
        grant => 'navigate');
    like $g->{body}, qr/SAX Filter Tee/, 'adapter grant: navigate allows content';
    unlike $g->{body}, qr{<form}, '... and refuses the form in the same grant';
    my $ge = $call->($get_req->('/product', 'sku=sku-2', ['Host' => 'localhost']),
        grant => 'navigate form');
    like $ge->{body}, qr{<form[^>]*action="/cart"},
        'adapter grant: adding form allows the action';

    # Streaming path carries the same options (trailing %o on render_stream).
    {
        package Axat86::Writer;
        sub new ($class, %o) { bless { writes => [], closed => 0, %o }, $class }
        sub write ($self, $chunk) { push @{ $self->{writes} }, $chunk; return }
        sub close ($self) { $self->{closed} = 1; return }
    }
    my $stream_of = sub ($token_b64) {
        my ($r, $rp) = $ctx->{app}->get_route('/product') or die 'no /product';
        my $vals = { sku => 'sku-2', sid => 's1', csrf => 'tok' };
        my $stream = Amin::AXA::HTTP->render_stream(
            $ctx->{spec}, $r->{fragment}, $vals, [], 'text/html',
            zcap_token => $token_b64);
        my @handles;
        my $responder = sub {
            my $w = Axat86::Writer->new;
            push @handles, $w;
            return $w;
        };
        $stream->($responder);
        return join '', map { $_->{writes}->@* } @handles;
    };
    my $s_all = $stream_of->(token(permissions => ['*']));
    like $s_all, qr/SAX Filter Tee/, 'streaming: broad token renders the product';
    like $s_all, qr{<form[^>]*action="/cart"}, '... including the form';
    my $s_narrow = $stream_of->(token(permissions => ['navigate']));
    like $s_narrow, qr/SAX Filter Tee/, 'streaming: navigate-only token renders content';
    unlike $s_narrow, qr{<form}, '... and seals before the form';

    # Boot-level grant: anonymous requests get the configured scope.
    my $ctx2 = Amin::AXA::HTTP->boot(
        app_dir           => $APP,
        machine_spec_path => "$APP/machine_spec.xml",
        grant             => 'navigate',
    );
    my $res2 = Amin::AXA::HTTP->handle($ctx2,
        $get_req->('/product', 'sku=sku-2', ['Host' => 'localhost']), stream => 0);
    like $res2->[2], qr/SAX Filter Tee/, 'boot grant: navigate allows the page';
    unlike $res2->[2], qr{<form}, '... and refuses the form';
}

done_testing;
