package Amin::AI::Chat;
use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::AI';

use Amin::AI qw(AI_NS);
use Amin::AI::ModelRegistry;
use Amin::AI::Provider::Registry;

use constant RC_AI_PROVIDER_ERROR => -6147;

# ═══════════════════════════════════════════════════════════════════════════
# Amin::AI::Chat — one chat turn: the whole conversation is the request, the
# streamed reply is the artifact.
#
#   <ai:provider id="openai" api="openai" base="https://…" key="…">
#     <ai:model id="amin-chat" upstream="gpt-4o-mini" kind="chat">
#       <ai:chat>
#         <ai:system>You are Amin…</ai:system>
#         <ai:message role="user">…</ai:message>
#         <ai:message role="assistant">…</ai:message>
#         <ai:message role="user">and now?</ai:message>
#       </ai:chat>
#     </ai:model>
#   </ai:provider>
#
# Messages are captured in document order (the turn is a sequence, unlike the
# field bags Music captures).  The reply streams as ai:stream channel="response"
# character data, so an in-process sink can paint it as it arrives, and the
# final ai:result kind="message" carries the text again for a caller that came
# in late.  The key rides only in the profile and the adapter; errors are
# redacted by the adapter before they reach the stream.
# ═══════════════════════════════════════════════════════════════════════════

sub name     { '' }
sub element  { 'chat' }
sub position { 'middle' }

sub _role ($r) {
    $r = lc($r // '');
    return $r =~ /\A(?:system|user|assistant)\z/ ? $r : 'user';
}

sub start_element ($self, $el) {
    my $ns = $el->{NamespaceURI} // '';
    my $ln = $el->{LocalName}    // '';
    if ($ns eq AI_NS()) {
        if ($ln eq 'chat') {
            @$self{qw(_msgs _cur_msg)} = ([], undef);
        }
        elsif (defined $self->{_msgs} && ($ln eq 'message' || $ln eq 'system')) {
            $self->{_cur_msg} = {
                role => $ln eq 'system' ? 'system' : _role($self->_attr($el, 'role')),
                text => '',
            };
        }
    }
    return $self->SUPER::start_element($el);
}

sub characters ($self, $d) {
    $self->{_cur_msg}{text} .= $d->{Data} // '' if $self->{_cur_msg};
    return $self->SUPER::characters($d);
}

sub end_element ($self, $el) {
    my $ns = $el->{NamespaceURI} // '';
    my $ln = $el->{LocalName}    // '';
    if ($ns eq AI_NS() && $self->{_cur_msg} && ($ln eq 'message' || $ln eq 'system')) {
        my $m = delete $self->{_cur_msg};
        (my $t = $m->{text}) =~ s/\A\s+|\s+\z//g;
        push $self->{_msgs}->@*, { role => $m->{role}, content => $t } if length $t;
    }
    return $self->SUPER::end_element($el);
}

sub on_article_close ($self, $el) {
    my $msgs = delete $self->{_msgs} // [];

    my $bind  = eval { require Amin::AI::Model; Amin::AI::Model->current_binding } // {};
    my $model = $bind->{model} // '';
    return unless length $model;

    my $denied = eval { require Amin::AI::Model; Amin::AI::Model->current_denied } || 0;
    return if $denied;

    if (!Amin::AI::ModelRegistry->is_allowed($model)) {
        return $self->_error($model, "model $model is not allowed");
    }
    if (!@$msgs) {
        return $self->_error($model, 'chat turn carried no messages');
    }

    my $provider = eval {
        Amin::AI::Provider::Registry->for_binding({
            id       => $bind->{provider} // '',
            api      => $bind->{api}      // '',
            provider => $bind->{provider} // '',
            base     => $bind->{base}     // '',
            key      => $bind->{key}      // '',
            upstream => $bind->{upstream} // '',
            kind     => $bind->{kind}     // '',
            timeout  => $bind->{timeout}  // 120,
        });
    };
    if (!$provider) {
        return $self->_error($model, 'no provider adapter for this binding');
    }
    if (!$provider->has_hop) {
        return $self->_error($model, 'ai:provider needs both base and key');
    }

    my $res = eval {
        $provider->chat(
            messages => $msgs,
            model    => $model,
            on_text  => sub ($delta, $full) {
                $self->_stream_chars($delta);
            },
        );
    };
    (my $why = $@ // '') =~ s/\s+\z//;
    $res = { ok => 0, msg => $why } if length $why || ref($res) ne 'HASH';

    $self->_close_stream;
    if (!$res->{ok}) {
        my $msg = $res->{msg} // 'chat turn failed';
        return $self->_error($model, $msg);
    }
    $self->_emit_ai('result',
        kind  => 'message',
        model => $model,
        chars => length($res->{text} // ''),
        text  => $res->{text} // '',
    );
    return;
}

# The reply is one open stream: the adapter's deltas arrive as characters and
# the UI treats the close as "done typing".
sub _open_stream ($self) {
    my $h = $self->Handler or return;
    return if $self->{_stream_open};
    $self->{_stream_open} = 1;
    $h->start_element({
        NamespaceURI => AI_NS(), LocalName => 'stream',
        Name => 'ai:stream', Prefix => 'ai',
        Attributes => {
            '{}channel' => {
                Name => 'ai:channel', LocalName => 'channel',
                Prefix => 'ai', NamespaceURI => AI_NS(),
                Value => 'response',
            },
        },
    });
    return;
}

sub _stream_chars ($self, $t) {
    return unless defined $t && length $t;
    $self->_open_stream;
    $self->Handler or return;
    $self->Handler->characters({ Data => "$t" });
    return;
}

sub _close_stream ($self) {
    return unless delete $self->{_stream_open};
    my $h = $self->Handler or return;
    $h->end_element({
        NamespaceURI => AI_NS(), LocalName => 'stream',
        Name => 'ai:stream', Prefix => 'ai',
    });
    return;
}

sub _error ($self, $model, $msg) {
    $self->_emit_ai('result',
        kind      => 'error',
        rc        => RC_AI_PROVIDER_ERROR,
        exit_kind => 'ai_provider_error',
        msg       => $msg,
        model     => $model,
    );
    return;
}

1;
