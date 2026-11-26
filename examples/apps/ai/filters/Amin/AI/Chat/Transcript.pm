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
        my $text = $m->{text} // '';
        my $calls = ref $m->{calls} eq 'ARRAY' ? $m->{calls} : [];
        next unless length $text || @$calls || $role eq 'tool';

        $self->_ui_start('card', id => 'turn-' . $i++);
        if ($role eq 'tool') {
            # A tool result is context, not conversation: name the tool and
            # clip the output so the answer stays the loudest thing on screen.
            $self->_ui_start('hstack');
            $self->_badge($m->{name} // 'tool');
            $self->_label(join ' · ', grep { length } 'tool', $self->_when($m->{time}));
            $self->_ui_end('hstack');
            my @lines = split /\n/, $text, -1;
            my $clip = join "\n", @lines[0 .. ($#lines < 12 ? $#lines : 12)];
            $clip .= "\n…" if @lines > 13;
            $clip = substr($clip, 0, 900) . '…' if length $clip > 900;
            if (length $clip) {
                $self->_ui_start('output');
                $self->_ui_text($clip);
                $self->_ui_end('output');
            }
            $self->_ui_end('card');
            next;
        }

        my $mine = $role eq 'user';
        my $who  = $mine ? 'you' : 'ai';
        my $meta = join ' · ', grep { length }
            ($mine ? () : $m->{model} // ''), $self->_when($m->{time});
        $self->_ui_start('hstack');
        $self->_badge($who);
        $self->_label($meta);
        $self->_ui_end('hstack');
        if ($mine) {
            $self->_text($text);
        }
        else {
            $self->_markdown($text) if length $text;
            $self->_label('called ' . join ', ', map { $_->{name} // 'tool' } @$calls)
                if @$calls;
        }
        $self->_ui_end('card');
    }
    $self->_ui_end('section');
    return;
}

1;
