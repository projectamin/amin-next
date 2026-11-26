package Amin::AI::Provider::Anthropic;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Provider::Base';

use JSON::PP;

# ═══════════════════════════════════════════════════════════════════════════
# Anthropic's Messages API.  Same chat contract as the compat adapters; the
# differences are wire shape only: a `messages` path, `x-api-key` instead of a
# bearer, a required max_tokens, the system prompt lifted out of the turn, and
# SSE frames that name their type (content_block_delta / text_delta).
# ═══════════════════════════════════════════════════════════════════════════

sub chat_path ($self) { 'messages' }

sub chat_headers ($self) {
    return {
        'Content-Type'      => 'application/json',
        'Accept'            => 'text/event-stream',
        'x-api-key'         => $self->{key} // '',
        'anthropic-version' => '2023-06-01',
    };
}

sub chat_body ($self, $req) {
    my @msgs   = @{ $req->{messages} || [] };
    my @system = map { $_->{content} }
        grep { ($_->{role} // '') eq 'system' && length($_->{content} // '') } @msgs;
    my @turn;
    for my $m (grep { ($_->{role} // '') ne 'system' } @msgs) {
        my ($role, $blocks) = $self->_turn_blocks($m);
        # Tool results are user turns; Messages wants one user message per
        # assistant turn, so adjacent user turns merge their blocks.
        if (@turn && $turn[-1]{role} eq $role && $role eq 'user') {
            push $turn[-1]{content}->@*, @$blocks;
        }
        else {
            push @turn, { role => $role, content => $blocks };
        }
    }
    my %body = (
        model      => ($self->{upstream} || $req->{model} || ''),
        max_tokens => ($req->{max_tokens} // 0) || 2048,
        messages   => \@turn,
        stream     => JSON::PP::true,
    );
    $body{system} = join "\n\n", @system if @system;
    my $tools = $self->chat_tools($req);
    $body{tools} = $tools if @$tools;
    return \%body;
}

sub _turn_blocks ($self, $m) {
    my $role = $m->{role} // '';
    if ($role eq 'tool') {
        return ('user', [ {
            type        => 'tool_result',
            tool_use_id => $m->{call_id} // '',
            content     => $m->{content} // '',
        } ]);
    }
    my @blocks;
    push @blocks, { type => 'text', text => $m->{content} }
        if length($m->{content} // '');
    for my $c (@{ $m->{calls} || [] }) {
        my $input = eval { JSON::PP->new->utf8->decode($c->{args} // '{}') };
        $input = {} unless ref $input eq 'HASH';
        push @blocks, {
            type  => 'tool_use',
            id    => $c->{id} // '',
            name  => $c->{name} // '',
            input => $input,
        };
    }
    return ($role eq 'assistant' ? 'assistant' : 'user', \@blocks);
}

sub chat_tools ($self, $req) {
    return [ map { {
        name         => $_->{name} // '',
        description  => $_->{description} // '',
        input_schema => $_->{parameters} // { type => 'object', properties => {} },
    } } @{ $req->{tools} || [] } ];
}

sub chat_text_frame ($self, $obj) {
    return '' unless ($obj->{type} // '') eq 'content_block_delta';
    my $d = ref $obj->{delta} eq 'HASH' ? $obj->{delta} : {};
    return '' unless ($d->{type} // '') eq 'text_delta';
    return defined $d->{text} && !ref $d->{text} ? $d->{text} : '';
}

sub chat_tool_frame ($self, $obj, $st) {
    my $type = $obj->{type} // '';
    my $idx  = defined $obj->{index} ? $obj->{index} : 0;
    if ($type eq 'content_block_start') {
        my $b = ref $obj->{content_block} eq 'HASH' ? $obj->{content_block} : {};
        if (($b->{type} // '') eq 'tool_use') {
            $st->{tc}{$idx} = { id => $b->{id} // '', name => $b->{name} // '', args => '' };
        }
    }
    elsif ($type eq 'content_block_delta') {
        my $d = ref $obj->{delta} eq 'HASH' ? $obj->{delta} : {};
        if (($d->{type} // '') eq 'input_json_delta') {
            my $slot = $st->{tc}{$idx} //= { id => '', name => '', args => '' };
            $slot->{args} .= $d->{partial_json} // '';
        }
    }
    return;
}

sub chat_calls_body ($self, $obj) {
    my $blocks = ref $obj->{content} eq 'ARRAY' ? $obj->{content} : [];
    return [ map {
        my $input = $_->{input};
        {
            id   => $_->{id} // '',
            name => $_->{name} // '',
            args => JSON::PP->new->utf8->encode(ref $input ? $input : {}),
        }
    } grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'tool_use' } @$blocks ];
}

sub chat_text_body ($self, $obj) {
    my $blocks = ref $obj->{content} eq 'ARRAY' ? $obj->{content} : [];
    return join '', map {
        ref $_ eq 'HASH' && ($_->{type} // '') eq 'text' && defined $_->{text} && !ref $_->{text}
            ? $_->{text} : ''
    } @$blocks;
}

# Extended thinking arrives as thinking_delta blocks before the answer text.
sub chat_reasoning_frame ($self, $obj) {
    return '' unless ($obj->{type} // '') eq 'content_block_delta';
    my $d = ref $obj->{delta} eq 'HASH' ? $obj->{delta} : {};
    return '' unless ($d->{type} // '') eq 'thinking_delta';
    return defined $d->{thinking} && !ref $d->{thinking} ? $d->{thinking} : '';
}

sub chat_reasoning_body ($self, $obj) {
    my $blocks = ref $obj->{content} eq 'ARRAY' ? $obj->{content} : [];
    return join '', map {
        ref $_ eq 'HASH' && ($_->{type} // '') eq 'thinking'
            && defined $_->{thinking} && !ref $_->{thinking} ? $_->{thinking} : ''
    } @$blocks;
}

1;
