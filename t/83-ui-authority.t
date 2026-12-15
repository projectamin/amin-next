#!/usr/bin/env perl
# t/83-ui-authority.t — the grant-driven ui: authority gate.
#
# A response is a stream: the consumer acts on element N while N+1… are still
# arriving, so nothing may wait for end_document.  The gate therefore decides
# each actionable ui: element (swap / navigate / form controls / media fetch)
# against the request's grant as it arrives, before any render filter sees it:
# a refusal drops that subtree and emits amin:status exit_kind="out_of_grant"
# in place.  That first refusal also seals the response — every later element
# is a no-op (never projected, its content never delivered), and only the
# elements already forwarded are closed — the same fail-fast shape as the
# command layer's halt latch: one error, then nothing further runs.
#
# No grant declared ⇒ the filter is inert (legacy hosts unchanged).  A grant,
# even an empty one, turns the gate on; an empty grant seals the document.
use v5.38; use warnings; use utf8;
use Test2::V0;
use Time::HiRes ();
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../perl-lib';

use XML::SAX::Base;
use Amin qw(NS);
use Amin::Filter::UI::Authority;
use Amin::Machine::Dispatcher;
use Amin::Machine::MachineSpec;

my $UI_NS = 'http://projectamin.org/ns/ui/1';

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
  sub warn  { return } }

sub el ($ns, $ln, %a) {
    my $pfx = $ns eq $UI_NS          ? 'ui'
            : $ns eq NS()            ? 'amin'
            : $ns =~ m{/ns/([^/]+)}  ? $1 : '';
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

# Drive a sequence of ops ({s=>elt}, {e=>elt}, {c=>text}) through a filter.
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
    return map { $_->{a} } grep { $_->{k} eq 's' && $_->{ln} eq 'status' && $_->{ns} eq NS() }
           @{ $r->{ev} };
}
sub has_start ($r, $ln) { scalar grep { $_->{ln} eq $ln } starts($r) }

# ── unit: no grant is inert; the filter only enforces what it is told ──────
{
    my $f = Amin::Filter::UI::Authority->new(Log => CapLog->new);
    my $r = drive($f,
        { s => el($UI_NS, 'swap', for => 'settings-panel', mode => 'append') },
        { c => 'paint' },
        { e => el($UI_NS, 'swap') },
        { s => el($UI_NS, 'navigate', to => 'https://example.test/x') },
        { e => el($UI_NS, 'navigate') },
    );
    ok has_start($r, 'swap'), 'no grant: a swap passes untouched';
    ok has_start($r, 'navigate'), '... and a navigate';
    is text($r), 'paint', '... with its content';
    is [statuses($r)], [], '... and no refusal is emitted';
}

# ── unit: an empty grant seals the document ────────────────────────────────
{
    my $log = CapLog->new;
    my $f = Amin::Filter::UI::Authority->new(Log => $log, grant => '');
    my $r = drive($f,
        { s => el($UI_NS, 'card') },
        { c => 'before' },
        { e => el($UI_NS, 'card') },
        { s => el($UI_NS, 'swap', for => 'activity-lane') },
        { c => 'injected' },
        { e => el($UI_NS, 'swap') },
        { s => el($UI_NS, 'text') },
        { c => 'after' },
        { e => el($UI_NS, 'text') },
    );
    ok has_start($r, 'card'), 'an empty grant leaves data kinds alone';
    ok !has_start($r, 'swap'), '... refuses an actionable kind';
    is text($r), 'before', '... drops the refused subtree whole';
    ok !has_start($r, 'text'), '... and every later element is a no-op';
    ok((grep { $_->{k} eq 'e' && $_->{ln} eq 'card' } @{ $r->{ev} }),
        '... while the elements already open still close');
    my @st = statuses($r);
    is scalar @st, 1, '... and says so once';
    is [ @{ $st[0] }{qw(rc exit_kind element capability target)} ],
        ['-5201', 'out_of_grant', 'swap', 'swap', 'activity-lane'],
        '... naming the element, capability and target';
    like $st[0]{msg}, qr/outside the grant \(needs swap:activity-lane\)/,
        '... with a message a person can act on';
    like join("\n", @{ $log->{errors} }),
        qr/<ui:swap> refused: 'swap:activity-lane' is not in the grant/,
        'the refusal is logged';
    like join("\n", @{ $log->{errors} }),
        qr/\[halt\] run aborted at the first out-of-grant element \(<ui:swap>\); later elements are not processed/,
        '... and the seal is announced once, as a halt';
}

# ── unit: a scoped grant allows only the named target ─────────────────────
{
    my $f = Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'swap:activity-lane');
    my $r = drive($f,
        { s => el($UI_NS, 'swap', for => 'activity-lane') },
        { c => 'live' },
        { e => el($UI_NS, 'swap') },
        { s => el($UI_NS, 'swap', for => 'settings-panel') },
        { c => 'hijack' },
        { e => el($UI_NS, 'swap') },
    );
    my @swap = grep { $_->{ln} eq 'swap' } starts($r);
    is scalar @swap, 1, 'one swap of two is forwarded';
    is $swap[0]{a}{for}, 'activity-lane', '... the one inside the grant';
    is text($r), 'live', '... and the other subtree is gone';
    my @st = statuses($r);
    is $st[0]{target}, 'settings-panel', 'the refusal names the target it wanted';
}

# ── unit: scope is a scheme for navigation and fetch ──────────────────────
{
    my $f = Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'navigate:https fetch:https');
    my $r = drive($f,
        { s => el($UI_NS, 'navigate', to => 'https://ok.test/') },
        { e => el($UI_NS, 'navigate') },
        { s => el($UI_NS, 'image', title => 'https://img.test/a.png') },
        { e => el($UI_NS, 'image') },
        { s => el($UI_NS, 'asyncimage', url => 'http://img.test/b.png') },
        { e => el($UI_NS, 'asyncimage') },
        { s => el($UI_NS, 'audio', src => 'https://cdn.test/c.mp3') },
        { e => el($UI_NS, 'audio') },
    );
    my @ok = map { $_->{ln} } grep { $_->{ns} eq $UI_NS } starts($r);
    is \@ok, ['navigate', 'image'],
        'https navigation and media pass, up to the first violation';
    my @st = statuses($r);
    is scalar @st, 1, 'the http media fetch is refused';
    is $st[0]{target}, 'http', '... naming the scheme it wanted';
    ok !has_start($r, 'audio'), '... and the sealed stream carries nothing after it';

    # The identity is the attribute the target renders, not a decoy: image's
    # src is its title, asyncimage's is url.  A same-named decoy cannot pass
    # a scheme the fetched URL does not use.
    my $decoy = drive(Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'fetch:https'),
        { s => el($UI_NS, 'image', url => 'https://ok.test/a.png',
                                   title => 'http://evil.test/a.png') },
        { e => el($UI_NS, 'image') },
    );
    is scalar(statuses($decoy)), 1,
        'image is fetched from title — a decoy url does not launder its scheme';
    my $decoy2 = drive(Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'fetch:https'),
        { s => el($UI_NS, 'asyncimage', src => 'https://ok.test/b.png',
                                        url => 'http://evil.test/b.png') },
        { e => el($UI_NS, 'asyncimage') },
    );
    is scalar(statuses($decoy2)), 1,
        'asyncimage is fetched from url, not the decoy src';
}

# ── unit: a bare capability allows any scope; * allows everything ─────────
{
    my $bare = Amin::Filter::UI::Authority->new(Log => CapLog->new, grant => 'form');
    my $r = drive($bare,
        { s => el($UI_NS, 'form', action => 'send') }, { e => el($UI_NS, 'form') },
        { s => el($UI_NS, 'form', action => 'other') }, { e => el($UI_NS, 'form') },
    );
    is scalar(grep { $_->{ln} ne 'status' } starts($r)), 2,
        'a bare capability covers every scope of that capability';
    is [statuses($r)], [], '... with no refusal';

    # Controls are data: the enclosing form owns the action, and no target
    # reads one off a control — so a scoped grant does not refuse them.
    my $ctl = drive(Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'swap:x'),
        { s => el($UI_NS, 'button', title => 'Go') }, { e => el($UI_NS, 'button') },
        { s => el($UI_NS, 'field', name => 'q') }, { e => el($UI_NS, 'field') },
    );
    is [statuses($ctl)], [], 'form controls pass as data, unscoped';
    is scalar(grep { $_->{ln} eq 'button' } starts($ctl)), 1, '... and are forwarded';

    my $all = Amin::Filter::UI::Authority->new(Log => CapLog->new, grant => '*');
    my $r2 = drive($all,
        { s => el($UI_NS, 'swap', for => 'x') }, { e => el($UI_NS, 'swap') },
        { s => el($UI_NS, 'navigate', to => 'mailto:a@b') }, { e => el($UI_NS, 'navigate') },
        { s => el($UI_NS, 'audio', src => 'file:///x') }, { e => el($UI_NS, 'audio') },
    );
    is [statuses($r2)], [], '* permits every actionable kind at any scope';
}

# ── unit: fail closed on what it cannot read ──────────────────────────────
{
    my $log = CapLog->new;
    my $f = Amin::Filter::UI::Authority->new(Log => $log, grant => 'swapp swap');
    my $r = drive($f,
        { s => el($UI_NS, 'swap', for => 'x') }, { e => el($UI_NS, 'swap') },
    );
    like join("\n", @{ $log->{errors} }),
        qr/unknown capability 'swapp' ignored \(fail-closed\)/,
        'an unknown capability token is logged and ignored';
    is [statuses($r)], [], '... the valid token still applies';

    my $scoped = Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => 'swap:activity-lane');
    my $r2 = drive($scoped,
        { s => el($UI_NS, 'swap') }, { c => 'unaddressed' }, { e => el($UI_NS, 'swap') },
    );
    is scalar(statuses($r2)), 1,
        'a scoped grant refuses an element that names no target (no fallback)';
}

# ── unit: a grant may be delivered as a list, and a seal closes the open ──
{
    my $f = Amin::Filter::UI::Authority->new(Log => CapLog->new,
        grant => ['swap:ok']);
    my $r = drive($f,
        { s => el($UI_NS, 'swap', for => 'ok') },
        { s => el($UI_NS, 'image', title => 'https://x.test/i.png') },
        { c => 'child' },
        { e => el($UI_NS, 'image') },
        { c => 'peer' },
        { e => el($UI_NS, 'swap') },
    );
    ok has_start($r, 'swap'), 'the allowed wrapper is forwarded';
    ok !has_start($r, 'image'), '... an actionable child outside the grant is not';
    is scalar(statuses($r)), 1, '... exactly one refusal inside it';
    unlike text($r), qr/child|peer/,
        '... the refused child and everything after it are no-ops';
    ok((grep { $_->{k} eq 'e' && $_->{ln} eq 'swap' } @{ $r->{ev} }),
        '... but the open wrapper still closes');
}

# ── the machine's own filter set: Guard → Authority → element fleet ──────
my $spec = Amin::Machine::MachineSpec->new->spec;
my @fleet = grep {
    my $c = $_->{class};
    $c eq 'Amin::Filter::UI::Guard'
        || $c eq 'Amin::Filter::UI::Authority'
        || ($c eq 'Amin::Filter::UI::Element::Swap'
            && ($_->{meta}{target} // '') eq 'html')
    } $spec->{filters}->@*;
is scalar @fleet, 3, 'the test fleet is Guard, Authority and the html swap filter';

# ── end to end through Dispatcher->run: the grant is request data ────────
{
    my $rec = bless {}, 'Rec';
    my $log = CapLog->new;
    my $xml = <<'XML';
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/" xmlns:ui="http://projectamin.org/ns/ui/1">
  <ui:card>
    <ui:text>before</ui:text>
    <ui:swap for="activity-lane" mode="append"><ui:text>live</ui:text></ui:swap>
    <ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap>
    <ui:text>after</ui:text>
  </ui:card>
</amin:profile>
XML
    Amin::Machine::Dispatcher->run(
        mode                => 'render',
        machine_spec        => { allowed => $spec->{allowed}, filters => \@fleet },
        Handler             => $rec,
        Log                 => $log,
        ui_os               => 'html',
        ui_grant            => 'swap:activity-lane',
        source_xml          => $xml,
    );

    my @tpl = grep { $_->{ln} eq 'template' && defined $_->{a}{'data-axa-swap'} }
              starts($rec);
    is [map { $_->{a}{'data-axa-swap'} } @tpl], ['activity-lane'],
        'run(): the in-grant swap is projected, the out-of-grant one never reaches the fleet';
    my @st = statuses($rec);
    is scalar @st, 1, 'run(): one refusal, in place';
    is [ @{ $st[0] }{qw(exit_kind capability target)} ],
        ['out_of_grant', 'swap', 'settings-panel'],
        '... naming the attempted target';
    ok !(grep { $_->{ln} eq 'swap' && ($_->{a}{for} // '') eq 'settings-panel' } starts($rec)),
        'the refused ui:swap itself is not forwarded either';
    my $out = text($rec);
    like $out, qr/before/,  'run(): content before the refusal arrives';
    like $out, qr/live/,    '... the allowed swap content arrives';
    unlike $out, qr/hijack/, '... the refused content never does';
    unlike $out, qr/after/,  '... and the response is sealed at the refusal';
}

# ── mid-stream: the decision is made while the stream is open, not at EOF ─
{
    my $rec = bless {}, 'Rec';
    my $log = CapLog->new;
    my $chain = Amin::Machine::Dispatcher::_build_chain(
        $rec, $log, 'render', { map => 1, ui => 1, ai => 1 },
        $spec->{allowed}, \@fleet, undef, 'html', $spec->{ui_dialects},
        undef, 'xml', $spec->{map_dialects}, 'swap:activity-lane');

    my $t0 = Time::HiRes::time();
    $chain->start_document({});
    my $card = el($UI_NS, 'card');
    $chain->start_element($card);

    # First byte: an allowed element is projected on the spot, before any end.
    my $first = el($UI_NS, 'text');
    $chain->start_element($first);
    $chain->characters({ Data => 'before' });
    $chain->end_element($first);
    my $first_out = grep { $_->{k} eq 's' } @{ $rec->{ev} };
    ok $first_out >= 1, 'the first element produces output before the document ends';
    cmp_ok(Time::HiRes::time() - $t0, '<', 0.1,
        '... within 100 ms of the first input event');

    my $ok_swap = el($UI_NS, 'swap', for => 'activity-lane', mode => 'append');
    $chain->start_element($ok_swap);
    $chain->characters({ Data => 'live' });
    $chain->end_element($ok_swap);

    my $bad_swap = el($UI_NS, 'swap', for => 'settings-panel', mode => 'append');
    my $before   = scalar @{ $rec->{ev} };
    $chain->start_element($bad_swap);
    my $added = [ @{ $rec->{ev} }[$before .. $#{ $rec->{ev} }] ];
    ok scalar @$added, 'the refusal is emitted as the element arrives';
    is [ map { $_->{k} . ':' . ($_->{ln} // '') } @$added ],
        [qw(s:result s:status e:status e:result)],
        '... as one complete amin:result/status pair, mid-stream';
    $chain->characters({ Data => 'hijack' });
    $chain->end_element($bad_swap);

    my $after = el($UI_NS, 'text');
    $chain->start_element($after);
    $chain->characters({ Data => 'after' });
    $chain->end_element($after);
    $chain->end_element($card);
    $chain->end_document({});

    my $out = text($rec);
    unlike $out, qr/hijack/, 'the refused console never reaches the consumer';
    unlike $out, qr/after/,  '... and the stream is sealed: later elements are no-ops';
    ok((grep { $_->{k} eq 'e' && $_->{ln} eq 'card' } @{ $rec->{ev} }),
        '... with the open card closed so the output terminates cleanly');
    my @st = statuses($rec);
    is scalar @st, 1, 'one refusal for the whole stream';
    cmp_ok(Time::HiRes::time() - $t0, '<', 1.0, 'the whole stream stays under 1 s');
}

# ── the refusal is not a false positive on the inert path ────────────────
{
    my $rec = bless {}, 'Rec';
    my $chain = Amin::Machine::Dispatcher::_build_chain(
        $rec, CapLog->new, 'render', { map => 1, ui => 1, ai => 1 },
        $spec->{allowed}, \@fleet, undef, 'html', $spec->{ui_dialects},
        undef, 'xml', $spec->{map_dialects}, undef);   # no grant
    my $card = el($UI_NS, 'card');
    $chain->start_document({});
    $chain->start_element($card);
    my $s = el($UI_NS, 'swap', for => 'settings-panel', mode => 'append');
    $chain->start_element($s);
    $chain->characters({ Data => 'anywhere' });
    $chain->end_element($s);
    $chain->end_element($card);
    $chain->end_document({});
    is [statuses($rec)], [], 'without a grant nothing is refused';
    my @tpl = grep { $_->{ln} eq 'template' } starts($rec);
    is scalar @tpl, 1, '... and the swap is projected as the host wrote it';
}

done_testing;
