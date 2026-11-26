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
    my @turn = map { { role => ($_->{role} // '') eq 'assistant' ? 'assistant' : 'user',
                      content => $_->{content} // '' } }
        grep { ($_->{role} // '') ne 'system' } @msgs;
    my %body = (
        model      => ($self->{upstream} || $req->{model} || ''),
        max_tokens => ($req->{max_tokens} // 0) || 2048,
        messages   => \@turn,
        stream     => JSON::PP::true,
    );
    $body{system} = join "\n\n", @system if @system;
    return \%body;
}

sub chat_text_frame ($self, $obj) {
    return '' unless ($obj->{type} // '') eq 'content_block_delta';
    my $d = ref $obj->{delta} eq 'HASH' ? $obj->{delta} : {};
    return '' unless ($d->{type} // '') eq 'text_delta';
    return defined $d->{text} && !ref $d->{text} ? $d->{text} : '';
}

sub chat_text_body ($self, $obj) {
    my $blocks = ref $obj->{content} eq 'ARRAY' ? $obj->{content} : [];
    return join '', map {
        ref $_ eq 'HASH' && ($_->{type} // '') eq 'text' && defined $_->{text} && !ref $_->{text}
            ? $_->{text} : ''
    } @$blocks;
}

1;
