#!/usr/bin/env perl
# t/63-music.t — Amin::AI::Music: a profile-scoped AI filter that drives a
# provider submit → poll loop and emits ai:update events as it advances, then
# stores the finished audio as a bc:object ref.
#
#   AI::Provider::Registry  api id → adapter (openrouter / deepinfra / stub)
#   AI::Music       (middle) submit → poll → ai:update … → bc:object
use v5.38; use warnings; use utf8;
use Test2::V0;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../perl-lib';

package FakeProviderUA {
    use v5.38;
    use experimental 'signatures';
    sub new ($class, %o) { bless { %o }, $class }
    sub post ($self, $url, $opts = {}) {
        $self->{last} = { method => 'POST', url => $url, %$opts };
        return $self->{fail} if $self->{fail};
        if (my $cb = $opts->{data_callback}) {
            my @chunks = ref $self->{sse} eq 'ARRAY' ? @{ $self->{sse} }
                                                   : ($self->{sse} // '');
            $cb->($_, {}) for grep { length } @chunks;
            return { success => 1, status => 200, reason => 'OK', content => '' };
        }
        return { success => 1, status => 200, reason => 'OK',
                 content => $self->{payload} // '' };
    }
    sub get ($self, $url, $opts = {}) {
        $self->{last} = { method => 'GET', url => $url, %$opts };
        return $self->{fail} if $self->{fail};
        return { success => 1, status => 200, reason => 'OK',
                 content => $self->{payload} // '' };
    }
}

require Amin::Machine::Dispatcher;
require Amin::Handler::Writer;
require Amin::Log::Standard;

my $AMIN_NS = 'http://projectamin.org/ns/2026/';
my $AI_NS   = 'http://projectamin.org/ns/ai/1';

sub build_zcap_token (%o) {
    my %o = (
        tiers          => [qw(shared metal-32c metal-16c metal-96c)],
        zones          => [qw(us-east-1 us-west-2 global shared)],
        netpols        => [ map "vpc-$_", 'a'..'z' ],
        max_redundancy => 255,
        vpc_quota      => 0xFFFFFFFF,
        memory_tier    => 5,
        tenant_id      => 't-test-permissive-00000000',
        ts             => 1735689600,
        @_,
    );
    require Amin::Test::ZCapSign;
    $o{permissions} //= ['*'];
    return Amin::Test::ZCapSign::make_zcap_token(%o);
}

my $ZC = build_zcap_token();

sub run_ai ($inner, %o) {
    my $mode = $o{mode} // 'render';
    my $xml = qq{<?xml version="1.0"?>}
        . qq{<amin:profile xmlns:amin="$AMIN_NS" xmlns:ai="$AI_NS">}
        . qq{<amin:zcap amin:token="$ZC"/>}
        . $inner
        . qq{</amin:profile>};
    return Amin::Machine::Dispatcher->run(
        source_xml => $xml,
        Handler    => Amin::Handler::Writer->new(indent => 0),
        Log        => Amin::Log::Standard->new(stderr => 0),
        mode       => $mode,
    );
}

# ── TR-MU.1: stub provider drives submit → poll → updates → bc:object ──
{
    my $out = run_ai(<<'TEN');
  <ai:provider id="stub" api="stub">
    <ai:model id="ace-step" upstream="acestep" kind="music">
      <ai:music>
        <ai:style>lo-fi, warm tape hiss</ai:style>
        <ai:prompt>rain on a tin roof</ai:prompt>
      </ai:music>
    </ai:model>
  </ai:provider>
TEN
    my @updates = ($out =~ /<ai:update\b/g);
    is(scalar @updates, 3, 'TR-MU.1: one ai:update per submit + poll step');
    like($out, qr/<ai:update[^>]*ai:progress="0"/,   'TR-MU.1: submit update progress=0');
    like($out, qr/<ai:update[^>]*ai:progress="50"/,  'TR-MU.1: first poll progress=50');
    like($out, qr/<ai:update[^>]*ai:progress="100"/, 'TR-MU.1: terminal poll progress=100');
    like($out, qr/<ai:update[^>]*ai:state="running"/, 'TR-MU.1: running state emitted');
    like($out, qr/<bc:object[^>]*bc:kind="audio"/, 'TR-MU.1: bc:object kind=audio emitted');
    like($out, qr/<bc:object[^>]*bc:hash="[0-9a-f]{64}"/, 'TR-MU.1: audio object carries a 64-hex hash');
    like($out, qr/<bc:object[^>]*bc:mime="audio\/stub"/, 'TR-MU.1: mime from the provider');
    like($out, qr/<bc:object[^>]*bc:model="ace-step"/, 'TR-MU.1: artifact names the model');
    unlike($out, qr/<ai:result[^>]*ai:kind="error"/, 'TR-MU.1: no error result on success');
}

# ── TR-MU.2: prod mode drops Tier-0 update events, keeps the bc:object ──
{
    my $out = run_ai(<<'TEN', mode => 'prod');
  <ai:provider id="stub" api="stub">
    <ai:model id="ace-step" upstream="acestep" kind="music">
      <ai:music>
        <ai:prompt>rain on a tin roof</ai:prompt>
      </ai:music>
    </ai:model>
  </ai:provider>
TEN
    unlike($out, qr/<ai:update/, 'TR-MU.2: Tier-0 updates dropped in prod');
    like($out, qr/<bc:object[^>]*bc:kind="audio"/, 'TR-MU.2: audio ref survives prod');
}

# ── TR-MU.3: ai:music under an unidentifiable ai:model → rc=-6145 ───────
# Under lexical nesting the model is inherited from the enclosing ai:model;
# a music action whose scope cannot name a model is refused, fail-closed.
{
    my $out = run_ai(<<'TEN');
  <ai:model>
    <ai:music>
      <ai:prompt>do bad things</ai:prompt>
    </ai:music>
  </ai:model>
TEN
    like($out, qr/<ai:result[^>]*ai:kind="error"/, 'TR-MU.3: undecidable model → error');
    like($out, qr/ai:rc="-6145"/, 'TR-MU.3: rc=-6145 (AI_MODEL_DENIED)');
    like($out, qr/ai:exit_kind="ai_model_denied"/, 'TR-MU.3: exit_kind=ai_model_denied');
    unlike($out, qr/<bc:object[^>]*bc:kind="audio"/, 'TR-MU.3: no artifact for a denied model');
}

# ── TR-MU.4: provider hop failure → rc=-6147, key not leaked ────────────
{
    require Amin::AI::Provider::Base;
    my $ua = FakeProviderUA->new(fail => {
        success => 0, status => 401, reason => 'Unauthorized',
        content => '{"error":{"message":"bad key"}}',
    });
    local $Amin::AI::Provider::Base::UA = $ua;
    my $out = run_ai(<<'TEN');
  <ai:provider id="deepinfra" api="deepinfra" base="http://127.0.0.1:9/v1" key="sk-test-not-for-output">
    <ai:model id="ace-step" upstream="acestep-v15-xl-sft" kind="music">
      <ai:music>
        <ai:prompt>rain on a tin roof</ai:prompt>
      </ai:music>
    </ai:model>
  </ai:provider>
TEN
    like($out, qr/<ai:result[^>]*ai:kind="error"/, 'TR-MU.4: provider failure → error');
    like($out, qr/ai:rc="-6147"/, 'TR-MU.4: rc=-6147 (AI_PROVIDER_ERROR)');
    like($out, qr/ai:exit_kind="ai_provider_error"/, 'TR-MU.4: exit_kind=ai_provider_error');
    unlike($out, qr/ai:msg="[^"]*sk-test-not-for-output/, 'TR-MU.4: key not in the error msg');
    unlike($out, qr/<bc:object[^>]*bc:kind="audio"/, 'TR-MU.4: no artifact after failure');
    like($ua->{last}{url}, qr{/v1/inference/acestep-v15-xl-sft$},
        'TR-MU.4: deepinfra POST v1/inference/<model>');
}

# ── TR-MU.5: audio hops require stream:true and reassemble the base64
#    audio deltas from the SSE frames (OpenRouter / compat shape) ───────
{
    require MIME::Base64;
    my $audio = 'waihanga-audio-payload';
    my $b64   = MIME::Base64::encode_base64($audio, '');   # no newline
    my ($p1, $p2) = (substr($b64, 0, 6), substr($b64, 6)); # split mid-stream
    my $ua = FakeProviderUA->new(sse => [
        qq{data: {"choices":[{"delta":{"content":"ok"}}]}\n\n},
        qq{data: {"choices":[{"delta":{"audio":{"data":"$p1","format":"mp3"}}}]}\n\n},
        qq{data: {"choices":[{"delta":{"audio":{"data":"$p2"}}}]}\n\n},
        qq{data: [DONE]\n\n},
    ]);
    local $Amin::AI::Provider::Base::UA = $ua;
    my $out = run_ai(<<'TEN');
  <ai:provider id="openrouter" api="openrouter" base="https://openrouter.ai/api/v1" key="sk-or-test">
    <ai:model id="amin-music" upstream="google/lyria-3-pro-preview" kind="music">
      <ai:music>
        <ai:prompt>rain on a tin roof</ai:prompt>
      </ai:music>
    </ai:model>
  </ai:provider>
TEN
    like($ua->{last}{url}, qr{/chat/completions$},
        'TR-MU.5: compat hop POSTs /chat/completions');
    like($ua->{last}{content}, qr/"stream":true/,
        'TR-MU.5: audio hop sets stream:true');
    like($ua->{last}{content}, qr/"modalities":\["text","audio"\]/,
        'TR-MU.5: openrouter asks for the audio modality');
    like($ua->{last}{headers}{Accept}, qr{text/event-stream},
        'TR-MU.5: Accept is text/event-stream');
    like($out, qr/<ai:update[^>]*ai:phase="stream"/,
        'TR-MU.5: a streaming hop reports progress mid-submit');
    like($out, qr/<ai:update[^>]*ai:bytes="\d+"/,
        'TR-MU.5: stream update carries the received byte count');
    like($out, qr/<bc:object[^>]*bc:kind="audio"/,
        'TR-MU.5: reassembled audio becomes a bc:object');
    like($out, qr/<bc:object[^>]*bc:size="@{[length $audio]}"/,
        'TR-MU.5: audio deltas concatenate back to the original bytes');
    like($out, qr/<bc:object[^>]*bc:mime="audio\/mpeg"/,
        'TR-MU.5: mp3 format maps to audio/mpeg');
    unlike($out, qr/<ai:result[^>]*ai:kind="error"/, 'TR-MU.5: no error result');
}

# ── TR-MU.6: a profile with no ai:music element is untouched ────────────
{
    my $out = run_ai(<<'TEN');
  <ai:model id="amin-chat-7b">
    <ai:request>
      <ai:prompt>hello</ai:prompt>
    </ai:request>
  </ai:model>
TEN
    unlike($out, qr/<ai:update/, 'TR-MU.6: no music filter work without ai:music');
    unlike($out, qr/<bc:object[^>]*bc:kind="audio"/, 'TR-MU.6: no audio object');
    like($out, qr/\[stub:amin-chat-7b\]/, 'TR-MU.6: unrelated chat path unchanged');
}

# ── TR-MU.7: model discovery: provider catalog filtered to music ────────
{
    my $ua = FakeProviderUA->new(payload => <<'JSON');
{"data":[
  {"id":"gpt-4o-mini","owned_by":"openai"},
  {"id":"text-embedding-3-small","owned_by":"openai"},
  {"id":"google/gemini-4-carbon","owned_by":"google",
   "architecture":{"modality":"text+image+file+audio+video->text",
                   "input_modalities":["text","image","file","audio","video"],
                   "output_modalities":["text"]}},
  {"id":"openai/gpt-audio","owned_by":"openai",
   "architecture":{"modality":"text+audio->text+audio",
                   "output_modalities":["text","audio"]}},
  {"id":"google/lyria-3-pro-preview","architecture":{"output_modalities":["audio"]}},
  {"id":"acestep-v15-xl-sft","owned_by":"deepinfra"},
  {"id":"suno-v4","capabilities":{"music":true}}
]}
JSON
    local $Amin::AI::Provider::Base::UA = $ua;
    my $out = run_ai(<<'TEN');
  <ai:provider id="openai" api="openai" base="https://api.example/v1" key="sk-secret-models">
    <ai:model id="amin-models" kind="models">
      <ai:models/>
    </ai:model>
  </ai:provider>
TEN
    like($ua->{last}{url}, qr{/v1/models$}, 'TR-MU.7: discovery GETs {base}/models');
    is($ua->{last}{headers}{Authorization}, 'Bearer sk-secret-models',
        'TR-MU.7: discovery carries the provider key');
    like($out, qr/<ai:catalog[^>]*ai:count="3"/, 'TR-MU.7: catalog counts only music models');
    like($out, qr/<ai:model(?=[^>]*ai:id="google\/lyria-3-pro-preview")(?=[^>]*ai:kind="music")[^>]*>/,
        'TR-MU.7: audio output modality is music-capable');
    like($out, qr/<ai:model(?=[^>]*ai:id="acestep-v15-xl-sft")(?=[^>]*ai:kind="music")[^>]*>/,
        'TR-MU.7: a music id from the catalog is kept');
    like($out, qr/<ai:model(?=[^>]*ai:id="suno-v4")[^>]*>/,
        'TR-MU.7: an explicit music capability is kept');
    unlike($out, qr/gpt-4o-mini|text-embedding-3-small/,
        'TR-MU.7: chat and embedding models are filtered out');
    unlike($out, qr/google\/gemini-4-carbon/,
        'TR-MU.7: an audio-input model that emits only text is filtered out');
    unlike($out, qr/openai\/gpt-audio/,
        'TR-MU.7: a conversational audio model is not a music model');
    unlike($out, qr/<ai:model[^>]*sk-secret-models/,
        'TR-MU.7: the key never rides on a catalog model');
    like($out, qr/<ai:catalog[^>]*ai:provider="openai"/,
        'TR-MU.7: the catalog names its provider');
}

# ── TR-MU.8: discovery failure is a provider error, key redacted ────────
{
    my $ua = FakeProviderUA->new(fail => {
        success => 0, status => 401, reason => 'Unauthorized',
        content => '{"error":{"message":"bad key sk-secret-models"}}',
    });
    local $Amin::AI::Provider::Base::UA = $ua;
    my $out = run_ai(<<'TEN');
  <ai:provider id="openai" api="openai" base="https://api.example/v1" key="sk-secret-models">
    <ai:model id="amin-models" kind="models">
      <ai:models/>
    </ai:model>
  </ai:provider>
TEN
    like($out, qr/<ai:result[^>]*ai:kind="error"/, 'TR-MU.8: discovery failure is an error result');
    like($out, qr/ai:rc="-6147"/, 'TR-MU.8: rc=-6147 (AI_PROVIDER_ERROR)');
    unlike($out, qr/ai:msg="[^"]*sk-secret-models/,
        'TR-MU.8: the key is redacted from the error');
}

# ── TR-MU.9: the offline stub still yields a music catalog ──────────────
{
    my $out = run_ai(<<'TEN');
  <ai:provider id="stub" api="stub">
    <ai:model id="amin-models" kind="models">
      <ai:models/>
    </ai:model>
  </ai:provider>
TEN
    like($out, qr/<ai:catalog[^>]*ai:count="1"/, 'TR-MU.9: stub discovery finds one model');
    like($out, qr/<ai:model(?=[^>]*ai:id="stub-music")(?=[^>]*ai:kind="music")[^>]*>/,
        'TR-MU.9: the stub model is music-capable');
}

done_testing();
