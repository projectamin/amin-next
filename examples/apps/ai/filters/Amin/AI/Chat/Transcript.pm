package Amin::AI::Chat::Transcript;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AI::App::Store;

# <app:transcript session=/> — the open conversation.  A user turn is plain
# text as typed; an assistant turn is markdown (the client runtime renders it,
# and the live turn paints with the same runtime).  Nothing here reads a key.
sub render ($self, $a) {
    my $sid = $a->{session} // '';
    my $s   = length $sid ? Amin::AI::App::Store->session($sid) : undef;

    $self->_ui_start('section', id => 'transcript', title => 'Conversation');
    if (!$s) {
        $self->_label('Start a chat to begin.');
        $self->_ui_end('section');
        return;
    }
    my @msgs = @{ $s->{messages} // [] };
    if (!@msgs) {
        $self->_label('Say something to get going.');
    }
    my $i = 0;
    for my $m (@msgs) {
        my $role = $m->{role} // 'user';
        my $mine = $role eq 'user';
        my $who  = $mine ? 'you' : $role eq 'assistant' ? 'ai' : 'system';
        my $meta = join ' · ', grep { length }
            ($mine ? () : $m->{model} // ''), $self->_when($m->{time});

        $self->_ui_start('card', id => 'turn-' . $i++);
        $self->_ui_start('hstack');
        $self->_badge($who);
        $self->_label($meta);
        $self->_ui_end('hstack');
        if ($mine) { $self->_text($m->{text}) } else { $self->_markdown($m->{text}) }
        $self->_ui_end('card');
    }
    $self->_ui_end('section');
    return;
}

1;
