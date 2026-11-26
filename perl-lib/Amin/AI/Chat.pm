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
    return $r =~ /\A(?:system|user|assistant|tool)\z/ ? $r : 'user';
}

sub start_element ($self, $el) {
    my $ns = $el->{NamespaceURI} // '';
    my $ln = $el->{LocalName}    // '';
    if ($ns eq AI_NS()) {
        if ($ln eq 'chat') {
            @$self{qw(_msgs _cur_msg _cur_call _tools)} = ([], undef, undef, []);
        }
        elsif (defined $self->{_tools} && $ln eq 'tool') {
            # <ai:tool name= description= schema='{"type":"object",…}'/>
            my $name = $self->_attr($el, 'name') // '';
            if ($name =~ /\A[a-z][a-z0-9_]{0,31}\z/) {
                my $schema = eval { require JSON::PP;
                    JSON::PP->new->utf8->decode($self->_attr($el, 'schema') // '{}') };
                push $self->{_tools}->@*, {
                    name        => $name,
                    description => $self->_attr($el, 'description') // '',
                    parameters  => ref $schema eq 'HASH' ? $schema
                                 : { type => 'object', properties => {} },
                };
            }
        }
        elsif (defined $self->{_cur_msg} && $ln eq 'call') {
            # <ai:call id= name=>{…args…}</ai:call> inside an assistant message
            my $name = $self->_attr($el, 'name') // '';
            if ($name =~ /\A[a-z][a-z0-9_]{0,31}\z/) {
                $self->{_cur_call} = {
                    id   => $self->_attr($el, 'id') // '',
                    name => $name,
                    args => '',
                };
            }
        }
        elsif (defined $self->{_msgs} && ($ln eq 'message' || $ln eq 'system')) {
            $self->{_cur_msg} = {
                role => $ln eq 'system' ? 'system' : _role($self->_attr($el, 'role')),
                text => '',
                call_id => $ln eq 'system' ? '' : ($self->_attr($el, 'call') // ''),
                calls => [],
            };
        }
    }
    return $self->SUPER::start_element($el);
}

sub characters ($self, $d) {
    if ($self->{_cur_call}) {
        $self->{_cur_call}{args} .= $d->{Data} // '';
    }
    elsif ($self->{_cur_msg}) {
        $self->{_cur_msg}{text} .= $d->{Data} // '';
    }
    return $self->SUPER::characters($d);
}

sub end_element ($self, $el) {
    my $ns = $el->{NamespaceURI} // '';
    my $ln = $el->{LocalName}    // '';
    if ($ns eq AI_NS() && $self->{_cur_call} && $ln eq 'call') {
        my $c = delete $self->{_cur_call};
        (my $args = $c->{args}) =~ s/\A\s+|\s+\z//g;
        $c->{args} = length $args ? $args : '{}';
        push $self->{_cur_msg}{calls}->@*, $c if $self->{_cur_msg};
    }
    if ($ns eq AI_NS() && $self->{_cur_msg} && ($ln eq 'message' || $ln eq 'system')) {
        my $m = delete $self->{_cur_msg};
        (my $t = $m->{text}) =~ s/\A\s+|\s+\z//g;
        my @calls = @{ delete $m->{calls} // [] };
        if (length $t || @calls) {
            my %msg = (role => $m->{role}, content => $t);
            $msg{call_id} = $m->{call_id}
                if $m->{role} eq 'tool' && length($m->{call_id} // '');
            $msg{calls} = \@calls if @calls;
            push $self->{_msgs}->@*, \%msg;
        }
    }
    return $self->SUPER::end_element($el);
}

sub on_article_close ($self, $el) {
    my $msgs  = delete $self->{_msgs}  // [];
    my $tools = delete $self->{_tools} // [];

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
            messages     => $msgs,
            model        => $model,
            tools        => $tools,
            on_text      => sub ($delta, $full) {
                $self->_stream_chars($delta, 'response');
            },
            on_reasoning => sub ($delta, $full) {
                $self->_stream_chars($delta, 'reasoning');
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
    my $text      = $res->{text}      // '';
    my $reasoning = $res->{reasoning} // '';
    my $calls     = $res->{calls}     // [];
    if (@$calls) {
        $self->_emit_turn($model, $text, $calls, $reasoning);
        return;
    }
    $self->_emit_ai('result',
        kind      => 'message',
        model     => $model,
        chars     => length $text,
        text      => $text,
        reasoning => $reasoning,
    );
    return;
}

# A turn can stream two interleaved channels: the model's reasoning ("thinking")
# arrives first, then the answer.  Opening one closes the other, so a consumer
# sees two complete streams in order.
sub _open_stream ($self, $channel = 'response') {
    my $h = $self->Handler or return;
    return if ($self->{_stream_open} // '') eq $channel;
    $self->_close_stream;
    $self->{_stream_open} = $channel;
    $h->start_element({
        NamespaceURI => AI_NS(), LocalName => 'stream',
        Name => 'ai:stream', Prefix => 'ai',
        Attributes => {
            '{}channel' => {
                Name => 'ai:channel', LocalName => 'channel',
                Prefix => 'ai', NamespaceURI => AI_NS(),
                Value => $channel,
            },
        },
    });
    return;
}

sub _stream_chars ($self, $t, $channel = 'response') {
    return unless defined $t && length $t;
    $self->_open_stream($channel);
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

# A turn that asks for tools: the same message result, with one ai:call child
# per call.  The args ride as the child's character data, so a long JSON body
# never has to survive attribute escaping.
sub _emit_turn ($self, $model, $text, $calls, $reasoning = '') {
    my $h = $self->Handler or return;
    my %attrs = ($self->_provenance_attrs(tier => 0), $self->_xmlns_ai_attr);
    my %v = (kind => 'message', model => $model, chars => length $text,
             text => $text, reasoning => $reasoning);
    for my $k (sort keys %v) {
        $attrs{"{}$k"} = {
            Name => "ai:$k", LocalName => $k, Prefix => 'ai',
            NamespaceURI => AI_NS(), Value => "$v{$k}",
        };
    }
    $h->start_element({
        NamespaceURI => AI_NS(), LocalName => 'result',
        Name => 'ai:result', Prefix => 'ai', Attributes => \%attrs,
    });
    for my $c (@$calls) {
        $h->start_element({
            NamespaceURI => AI_NS(), LocalName => 'call',
            Name => 'ai:call', Prefix => 'ai',
            Attributes => {
                '{}id' => {
                    Name => 'ai:id', LocalName => 'id', Prefix => 'ai',
                    NamespaceURI => AI_NS(), Value => $c->{id} // '',
                },
                '{}name' => {
                    Name => 'ai:name', LocalName => 'name', Prefix => 'ai',
                    NamespaceURI => AI_NS(), Value => $c->{name} // '',
                },
            },
        });
        $h->characters({ Data => $c->{args} // '{}' });
        $h->end_element({
            NamespaceURI => AI_NS(), LocalName => 'call',
            Name => 'ai:call', Prefix => 'ai',
        });
    }
    $h->end_element({
        NamespaceURI => AI_NS(), LocalName => 'result',
        Name => 'ai:result', Prefix => 'ai',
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
