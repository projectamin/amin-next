package Amin::AI::Chat::Chat;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Time::HiRes ();
use Amin::AI::Chat::Run;

# <app:chat text= model= agent= session= csrf=/> — one turn, painted while it
# runs.  The page places this inside the activity lane: the user's message and
# a waiting assistant card go out first, each streamed delta is a ui:swap that
# appends markdown to the card, and the finished reply replaces it.  The hop is
# a concrete profile dispatched in this process by Amin::AI::Chat::Run.
sub render ($self, $a) {
    my $text  = $a->{text} // '';
    my $who   = length($a->{agent} // '') ? $a->{agent} : 'amin';
    my $model = $a->{model} // '';

    $self->_swap('append', 'activity-lane', sub {
        $self->_ui_start('card', id => 'live-user');
        $self->_ui_start('hstack');
        $self->_badge('you');
        $self->_label('now');
        $self->_ui_end('hstack');
        $self->_text($text);
        $self->_ui_end('card');

        $self->_ui_start('card', id => 'live-card');
        $self->_ui_start('hstack');
        $self->_badge('ai');
        $self->_label(join ' · ', grep { length } $who, $model);
        $self->_ui_end('hstack');
        $self->_ui_start('text', id => 'live-status');
        $self->_ui_text('thinking');
        $self->_ui_end('text');
        $self->_leaf('markdown', '', id => 'live-text');
        $self->_ui_end('card');
    });

    my $t0     = Time::HiRes::time();
    my $last_t = 0;
    my $last_n = 0;
    my $delta  = '';
    my $res = eval {
        Amin::AI::Chat::Run->send(%$a, on_text => sub {
            my ($d, $full) = @_;
            $delta .= $d;
            my $now = Time::HiRes::time();
            return if $now - $last_t < 0.12 && length($full) - $last_n < 48;
            $last_t = $now;
            $last_n = length $full;
            my $paint = $delta;
            $delta = '';
            my $line = Amin::AI::Chat::Run->progress_line(length $full, int($now - $t0));
            $self->_swap('md-append', 'live-text', sub { $self->_leaf('markdown', $paint) });
            $self->_swap('text', 'live-status', sub { $self->_text($line) });
        });
    };
    if (!$res) {
        (my $why = $@ // 'unknown error') =~ s/\s+\z//;
        $res = { err => $why };
    }

    $self->_swap('replace', 'live-card', sub {
        $self->_ui_start('card');
        $self->_ui_start('hstack');
        $self->_badge('ai');
        $self->_label(join ' · ', grep { length } ($res->{model} // $model), 'just now');
        $self->_ui_end('hstack');
        if ($res->{err}) {
            $self->_alert($res->{err});
            $self->_label('The message was kept; send another or change the model.');
        }
        else {
            $self->_markdown($res->{text});
        }
        $self->_ui_end('card');
    });
    return;
}

1;
