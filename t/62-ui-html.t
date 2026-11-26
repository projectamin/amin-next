#!/usr/bin/env perl
# t/62-ui-html.t — `--os=html`: the ui: IR projected to XHTML (axa-plan §4.5, §6 M0).
#
#   <ui:*>  ──html host──▶  real html:* XHTML events, handed to
#                            Amin::Handler::HTML, which serialises + escapes them
#                            and drops every non-html event.  The raw ui: subtree
#                            rides along additively but never reaches the page, and
#                            no markup is ever built from a string (§4.5).
#
# One IR, one more dialect: the same 43-element filter fleet + one Target::HTML.
use v5.38; use warnings; use utf8;
use Test2::V0;
use File::Basename qw(dirname);
use Path::Tiny qw(path);
use lib dirname(__FILE__) . '/../perl-lib';

my $ROOT = path(dirname(__FILE__))->parent->absolute;
my $amin = "$ROOT/bin/amin";
my $SHOP = "$ROOT/examples/apps/shop-ui/map+ui.xml";

# Prepend (never replace) PERL5LIB: mise may already provide the real local-lib.
$ENV{PERL5LIB} = join ':', "$ROOT/perl-lib",
    (grep { -d } "$ROOT/local/lib/perl5"),
    (grep length, $ENV{PERL5LIB} // '');

sub run_bin {
    open(my $p, '-|', $^X, '-I', "$ROOT/perl-lib", '-I', "$ROOT/local/lib/perl5", @_)
        or die "popen: $!";
    local $/; my $o = <$p>; close $p;
    ($o, $? >> 8);
}

# ═══════════════════════════════════════════════════════════════════════════
# 1. shop-ui → a real HTML5 document, well-formed, with no ui: leakage.
# ═══════════════════════════════════════════════════════════════════════════
my ($html, $rc) = run_bin($amin, 'ui', $SHOP, '--os=html');
is($rc, 0, 'amin ui --os=html exits 0');
like($html, qr/^<!DOCTYPE html>/, 'emits <!DOCTYPE html>');
is(scalar(() = $html =~ /<html\b[^>]*\blang\s*=/g), 1, 'exactly one <html lang=...>');
unlike($html, qr/<ui:/, 'no ui: element reaches the page');
is(scalar(() = $html =~ /\{\.\/\@flavor\}/g), 1,
    'the ui:text binding appears exactly once (the additive ui: copy is dropped)');

like($html, qr{<main\b.*?</main>}s,                    'ui:scene → <main>');
like($html, qr{<ul\b.*?<li\b.*?</li>.*?</ul>}s,        'ui:list / ui:row → <ul> / <li>');
like($html, qr{<span class="badge">},                  'ui:badge → <span class="badge">');
like($html, qr{<p>\s*\{\.\/\@flavor\}</p>},            'ui:text body reaches <p>, exactly once');
like($html, qr{<canvas class="sparkline">},            'ui:sparkline → <canvas class="sparkline">');
like($html, qr{<a href="server-detail-\{\@id\}">},     'ui:navigate → <a href=…>');
like($html, qr{<article>.*?<img alt="" src="bundle://out/map\.svg"/>\s*</article>}s,
    'ui:card / ui:asyncimage → <article> / a void <img …/>');

use XML::LibXML;
my $doc = eval { XML::LibXML->load_xml(string => $html) };
is($@, '', 'html output is well-formed XML/XHTML (parses without error)');
is(ref($doc), 'XML::LibXML::Document', 'parsed to an XML::LibXML::Document');
if (ref $doc) {
    my $root = $doc->documentElement;
    is($root->localName, 'html', 'document root is <html>');
    is($root->getAttribute('lang'), 'en', '<html lang="en">');
}

# ═══════════════════════════════════════════════════════════════════════════
# 2. A single <ui:text> carrying markup renders escaped (never raw).
# ═══════════════════════════════════════════════════════════════════════════
my $tmp = Path::Tiny->tempfile(SUFFIX => '.xml');
$tmp->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.escape" amin:version="0.1.0">
  <ui:app title="Escape">
    <ui:text kind="headline">&lt;script&gt;alert(1)&lt;/script&gt;</ui:text>
  </ui:app>
</amin:profile>
XML

my ($esc, $rc2) = run_bin($amin, 'ui', "$tmp", '--os=html');
is($rc2, 0, 'escape fixture renders');
like($esc, qr{<p>\s*&lt;script&gt;alert\(1\)&lt;/script&gt;</p>},
    '<ui:text> content is HTML-escaped, not emitted raw');
unlike($esc, qr{<script>}, 'no unescaped <script> element reaches the page');
is(scalar(() = $esc =~ /alert\(1\)/g), 1, 'the payload appears exactly once (no ui: duplicate)');

# ═══════════════════════════════════════════════════════════════════════════
# 3. --os=tty is the untouched pass-through stream: not a page, ui: intact.
# ═══════════════════════════════════════════════════════════════════════════
my ($tty, $rc3) = run_bin($amin, 'ui', $SHOP, '--os=tty');
is($rc3, 0, 'amin ui --os=tty exits 0');
unlike($tty, qr/<!DOCTYPE/, 'tty output is the pass-through profile, not a page');
like($tty, qr/<ui:app\b/, 'tty re-emits the whole ui: subtree (for a later render host)');
# The bundle's profile carries an <amin:cond name="os"> branch that is resolved
# for the host at compile time, so the pass-through bytes are per-OS by design
# (the linux branch is the large one).
my %TTY_BYTES = (linux => 5920, darwin => 4188);
if (my $want = $TTY_BYTES{$^O}) {
    is(length($tty), $want, "--os=tty byte-stable baseline ($want bytes on $^O)");
} else {
    ok(length($tty), "--os=tty produced the pass-through profile (no byte baseline on $^O)");
}

# ═══════════════════════════════════════════════════════════════════════════
# 4. ui:swap — a streamed update fragment becomes an inert <template> plus one
#    target-owned runtime that applies it to its addressed element.
# ═══════════════════════════════════════════════════════════════════════════
my $sw = Path::Tiny->tempfile(SUFFIX => '.xml');
$sw->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.swap" amin:version="0.1.0">
  <ui:app title="Swap">
    <ui:column id="log">
      <ui:text>first</ui:text>
    </ui:column>
    <ui:swap for="log" mode="append">
      <ui:card><ui:text>second</ui:text></ui:card>
    </ui:swap>
    <ui:swap for="log" mode="text">
      <ui:text>replaced</ui:text>
    </ui:swap>
  </ui:app>
</amin:profile>
XML

my ($swh, $rc4) = run_bin($amin, 'ui', "$sw", '--os=html');
is($rc4, 0, 'swap fixture renders');
is(scalar(() = $swh =~ /<script>/g), 1,
    'the swap runtime is emitted once, before the first swap');
like($swh, qr{<div class="column" id="log">.*?</div>}s,
    'the addressed element carries its id');
like($swh, qr{<template data-axa-mode="append" data-axa-swap="log">.*?</template>}s,
    'ui:swap mode=append → an inert template addressed at its target');
like($swh, qr{<template data-axa-mode="text" data-axa-swap="log">.*?</template>}s,
    'ui:swap mode=text → a second template');
like($swh, qr{<template data-axa-mode="append"[^>]*>\s*<article>},
    'the swap subtree renders inside the template');
unlike($swh, qr/<ui:/, 'no ui: element reaches the page');
my $swdoc = eval { XML::LibXML->load_xml(string => $swh) };
is($@, '', 'swap page is well-formed XML/XHTML');

# ═══════════════════════════════════════════════════════════════════════════
# 5. ui:audio — a transport element with its own source; the browser owns the
#    transport, so it opens with controls and stays open for fallback text.
# ═══════════════════════════════════════════════════════════════════════════
my $au = Path::Tiny->tempfile(SUFFIX => '.xml');
$au->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.audio" amin:version="0.1.0">
  <ui:app title="Audio">
    <ui:audio src="/audio/take.mp3" title="take"/>
  </ui:app>
</amin:profile>
XML

my ($auh, $rc5) = run_bin($amin, 'ui', "$au", '--os=html');
is($rc5, 0, 'audio fixture renders');
like($auh, qr{<audio\b[^>]*\bsrc="/audio/take\.mp3"}, 'ui:audio src → <audio src=…>');
like($auh, qr{<audio\b[^>]*\bcontrols="controls"}, 'the player carries controls');
like($auh, qr{</audio>}, 'ui:audio stays open (it is not a void element)');
unlike($auh, qr/<ui:/, 'no ui: element reaches the page');
is(eval { XML::LibXML->load_xml(string => $auh) ? 1 : 0 }, 1,
    'audio page is well-formed XML/XHTML');

# ═══════════════════════════════════════════════════════════════════════════
# 6. ui:player / ui:equalizer — the neutral AV construct becomes one figure
#    whose runtime owns the meter, emitted once per page.
# ═══════════════════════════════════════════════════════════════════════════
my $pl = Path::Tiny->tempfile(SUFFIX => '.xml');
$pl->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.player" amin:version="0.1.0">
  <ui:app title="Player">
    <ui:player title="take" id="live-player">
      <ui:audio src="/audio/take.mp3" title="take"/>
      <ui:equalizer bars="24" mode="wave" id="live-eq"/>
    </ui:player>
  </ui:app>
</amin:profile>
XML

my ($plh, $rc6) = run_bin($amin, 'ui', "$pl", '--os=html');
is($rc6, 0, 'player fixture renders');
like($plh, qr{<figure\b[^>]*\bclass="player"[^>]*\bdata-axa-player="1"},
    'ui:player → a player figure');
like($plh, qr{<figure\b[^>]*\baria-label="take"}, 'the player carries its title');
like($plh, qr{<figure\b[^>]*\bid="live-player"}, 'ui:id rides through onto the figure');
like($plh, qr{<audio\b[^>]*\bsrc="/audio/take\.mp3"}, 'the transport is a child of the player');
like($plh, qr{<canvas\b[^>]*\bdata-axa-eq="1"[^>]*\bdata-bars="24"[^>]*\bdata-mode="wave"},
    'ui:equalizer → a canvas carrying its shape');
like($plh, qr{<canvas\b[^>]*\bid="live-eq"}, 'ui:id rides through onto the meter');
like($plh, qr{<canvas\b[^>]*\baria-hidden="true"}, 'the meter is decorative to assistive tech');
like($plh,
    qr{<figure\b[^>]*data-axa-player="1".*?<audio\b.*?</audio>.*?<canvas\b[^>]*data-axa-eq="1".*?</figure>}s,
    'transport and meter nest inside the player figure');
is(scalar(() = $plh =~ /<script>/g), 1, 'the player runtime is emitted once per page');
unlike($plh, qr/<ui:/, 'no ui: element reaches the page');
is(eval { XML::LibXML->load_xml(string => $plh) ? 1 : 0 }, 1,
    'player page is well-formed XML/XHTML (the inline runtime is XML-safe)');

# The meter's shape is clamped like Target::Base::eq_bars: two digits and
# 2..=64, else 32; an unknown mode falls back to bars (Rust mirrors this).
my $pq = Path::Tiny->tempfile(SUFFIX => '.xml');
$pq->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.eq-defaults" amin:version="0.1.0">
  <ui:app title="Meters">
    <ui:equalizer/>
    <ui:equalizer bars="007" mode="pulse"/>
    <ui:equalizer bars="64"/>
  </ui:app>
</amin:profile>
XML
my ($pqh, $rc7) = run_bin($amin, 'ui', "$pq", '--os=html');
is($rc7, 0, 'meter-defaults fixture renders');
is(scalar(() = $pqh =~ /data-bars="32"/g), 2, 'missing/triple-digit bars clamp to 32');
is(scalar(() = $pqh =~ /data-bars="64"/g), 1, 'the upper bound is accepted');
is(scalar(() = $pqh =~ /data-mode="bars"/g), 3, 'unknown/missing mode is bars');

# ═══════════════════════════════════════════════════════════════════════════
# 7. ui:app@theme selects the target's look.  The sheet is shared with the
#    Rust target (include_str! of these same files), `:where()`-only so an
#    app's ui:style still wins, and one <style> per page; an absent or
#    unknown theme gets the default look, never an error.
# ═══════════════════════════════════════════════════════════════════════════
sub themed {
    my ($theme) = @_;
    my $f = Path::Tiny->tempfile(SUFFIX => '.xml');
    my $attr = defined $theme ? qq{ theme="$theme"} : '';
    $f->spew_utf8(<<~"XML");
    <?xml version="1.0" encoding="UTF-8"?>
    <amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
                  xmlns:ui="http://projectamin.org/ns/ui/1"
                  amin:id="io.projectamin.test.theme" amin:version="0.1.0">
      <ui:app title="Themed"$attr>
        <ui:text title="hi"/>
      </ui:app>
    </amin:profile>
    XML
    my $label = defined $theme ? $theme : '(default)';
    my ($out, $rc) = run_bin($amin, 'ui', "$f", '--os=html');
    is($rc, 0, "theme fixture ($label) renders");
    return $out;
}

my $plain = themed(undef);
like($plain, qr/--md-primary:#6750a4/, 'no theme → the default sheet');
unlike($plain, qr/--nz-signal/, 'the default sheet is not the studio one');
is(scalar(() = $plain =~ /<style>/g), 1, 'exactly one <style> per page');

my $soft = themed('soft-studio');
like($soft, qr/--nz-signal:/, 'theme="soft-studio" → the studio sheet');
unlike($soft, qr/--md-primary/, 'the studio sheet replaces (not stacks on) the default');
is(scalar(() = $soft =~ /<style>/g), 1, 'still exactly one <style>');
like($soft, qr{nz-rise}, 'the studio sheet carries its entrance motion');
is(eval { XML::LibXML->load_xml(string => $soft) ? 1 : 0 }, 1,
    'themed page is well-formed XML/XHTML (the sheet is inline-safe)');

my $bogus = themed('no-such-theme');
like($bogus, qr/--md-primary:#6750a4/, 'an unknown theme falls back to the default look');
unlike($bogus, qr/--nz-signal/, 'an unknown theme never half-applies');

like(themed('../../etc/passwd'), qr/--md-primary:/, 'a non-sheet theme name is defaulted, not opened');

# ═══════════════════════════════════════════════════════════════════════════
# 8. ui:visualizer — the app names a curated mode; the target owns the shader.
#    One non-executable base64 payload (raw GLSL could carry '<') and one
#    runtime per page paint every canvas through one pooled WebGL context.
# ═══════════════════════════════════════════════════════════════════════════
use MIME::Base64 qw(decode_base64);

my $vis = Path::Tiny->tempfile(SUFFIX => '.xml');
$vis->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.visualizer" amin:version="0.1.0">
  <ui:app title="Visualizer" theme="soft-studio">
    <ui:visualizer mode="ripple" id="hero"/>
    <ui:visualizer mode="vortex"/>
    <ui:visualizer mode="nope"/>
    <ui:visualizer/>
  </ui:app>
</amin:profile>
XML
my ($vh, $rc8) = run_bin($amin, 'ui', "$vis", '--os=html');
is($rc8, 0, 'visualizer fixture renders');
is(scalar(() = $vh =~ /<canvas\b[^>]*\bdata-axa-vis="1"/g), 4,
    'every ui:visualizer becomes a canvas');
like($vh, qr{<canvas\b[^>]*\bclass="vis"[^>]*\bdata-mode="ripple"[^>]*\bid="hero"},
    'the curated mode and ui:id ride through');
is(scalar(() = $vh =~ /data-mode="plasma"/g), 2,
    'unknown and missing modes fall back to plasma');
is(scalar(() = $vh =~ /data-axa-vis-shader="1"/g), 1,
    'the shader payload is emitted once per page');
is(scalar(() = $vh =~ /<script>/g), 1, 'the visualizer runtime is emitted once');
my ($b64) = $vh =~ /data-axa-vis-shader="1"[^>]*>\s*([A-Za-z0-9+\/=]+)\s*<\/script>/;
ok(defined $b64 && length $b64, 'the shader payload is base64 text');

# The authoring source is the .glsl file; the payload is its base64.  This is
# the drift check: edit the shader, regenerate the payload, or fail here.
my $glsl = path($ROOT, 'perl-lib/Amin/UI/Target/HTML/shaders/visualizer.glsl')->slurp;
is(decode_base64($b64 // ''), $glsl, 'the payload decodes to the authored shader');
my $rt = path($ROOT, 'perl-lib/Amin/UI/Target/HTML/runtimes/visualizer.js')->slurp;
unlike($rt, qr/[<&]/, 'the runtime is XML-safe (script text carries no raw < or &)');
is(eval { XML::LibXML->load_xml(string => $vh) ? 1 : 0 }, 1,
    'visualizer page is well-formed XML/XHTML');

# ═══════════════════════════════════════════════════════════════════════════
# 9. ui:code / ui:output / ui:diff / ui:gate — the workspace construct.  Code
#    and output are leaves whose text is the body; diff splits its text into
#    per-line spans; gate draws a titled card whose state picks the accent.
# ═══════════════════════════════════════════════════════════════════════════
my $ws = Path::Tiny->tempfile(SUFFIX => '.xml');
$ws->spew_utf8(<<'XML');
<?xml version="1.0" encoding="UTF-8"?>
<amin:profile xmlns:amin="http://projectamin.org/ns/2026/"
              xmlns:ui="http://projectamin.org/ns/ui/1"
              amin:id="io.projectamin.test.workspace" amin:version="0.1.0">
  <ui:app title="Workspace" theme="soft-studio">
    <ui:code lang="Rust" id="snippet">fn main() { println!("hi &amp; bye"); }</ui:code>
    <ui:code lang="../../etc/passwd">plain</ui:code>
    <ui:output state="err" id="run-out">error: boom</ui:output>
    <ui:output>still going</ui:output>
    <ui:diff file="src/main.rs" adds="3" dels="1">--- a/src/main.rs
+++ b/src/main.rs
@@ -1 +1 @@
-old
+new
 ctx</ui:diff>
    <ui:gate id="g1" title="Run tests" kind="exec" state="pending">
      <ui:text>cargo test</ui:text>
    </ui:gate>
    <ui:gate title="Auto-approved" state="auto"/>
  </ui:app>
</amin:profile>
XML
my ($wsh, $rc9) = run_bin($amin, 'ui', "$ws", '--os=html');
is($rc9, 0, 'workspace fixture renders');
like($wsh, qr{<pre class="code"[^>]*data-lang="rust"[^>]*id="snippet">},
    'ui:code → a pre labelled with its lowered language');
like($wsh, qr{<code class="lang-rust">\s*fn main\(\) \{ println!\(&quot;hi &amp; bye&quot;\); \}</code>},
    'the body is escaped and wrapped in a language code leaf');
is(scalar(() = $wsh =~ /data-lang="rust"/g), 1, 'the language label appears once');
like($wsh, qr{<pre\b[^>]*\bclass="code"(?![^>]*data-lang)[^>]*>\s*<code class="code">\s*plain</code>},
    'a non-token language is dropped, falling back to the plain code class');
like($wsh, qr{<pre\b[^>]*\bclass="output"[^>]*\bdata-state="err"[^>]*\bid="run-out">},
    'ui:output carries its state and id');
like($wsh, qr{<code class="output">\s*error: boom</code>}, 'the output body is its text');
is(scalar(() = $wsh =~ /data-state="running"/g), 1, 'a missing state is running');
like($wsh, qr{<div\b[^>]*\bclass="diff"[^>]*\bdata-adds="3"[^>]*\bdata-dels="1"[^>]*\bdata-file="src/main\.rs">},
    'ui:diff carries its file and counts');
is(scalar(() = $wsh =~ /<span class="dl d-meta">/g), 2, 'both file headers are metadata');
like($wsh, qr{<span class="dl d-hunk">\s*@@ -1 \+1 @@</span>}, 'a hunk header is its own span');
like($wsh, qr{<span class="dl d-del">\s*-old</span>}, 'a removal is a del span');
like($wsh, qr{<span class="dl d-add">\s*\+new</span>}, 'an addition is an add span');
like($wsh, qr{<span class="dl d-ctx">\s* ctx</span>}, 'a context line is a ctx span');
like($wsh, qr{<article\b[^>]*\bclass="gate"[^>]*\bdata-gate="g1"[^>]*\bdata-state="pending"},
    'ui:gate → an article keyed by its id');
like($wsh, qr{<header>\s*<h2>\s*Run tests</h2>\s*<span class="badge">\s*exec</span>\s*</header>},
    'the gate header names the action and its kind');
like($wsh, qr{<span class="badge">\s*approval</span>}, 'a missing kind falls back to approval');
is(scalar(() = $wsh =~ /data-state="auto"/g), 1, 'gate state passes through the closed set');
unlike($wsh, qr/<ui:/, 'no ui: element reaches the page');
is(eval { XML::LibXML->load_xml(string => $wsh) ? 1 : 0 }, 1,
    'workspace page is well-formed XML/XHTML');

done_testing;
