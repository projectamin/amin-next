package Amin::AI::Chat::Rail;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_short);
use Amin::AI::App::Store;

# <app:rail session= csrf=/> — the conversation list, newest first, with the
# open one marked and a form to start another.  Opening a chat is a GET: the
# session id is in the URL and the page reads it back.
sub render ($self, $a) {
    my $cur = $a->{session} // '';
    my $list = Amin::AI::App::Store->sessions(20);

    $self->_ui_start('section', id => 'sessions', title => 'Chats');
    $self->_form('session.new', sub { $self->_button('New chat') });
    if (!@$list) {
        $self->_label('No chats yet.');
    }
    for my $s (@$list) {
        my $on = $s->{id} eq $cur;
        $self->_get_form('/', sub {
            $self->_ui_start('card', id => 'session-' . $s->{id});
            $self->_ui_start('hstack');
            $self->_badge($s->{count});
            $self->_label($on ? 'open' : _short($s->{title}, 32));
            $self->_ui_end('hstack');
            $self->_text(_short($s->{title}, 72)) if $on;
            $self->_label($self->_when($s->{time}));
            $self->_button($on ? 'reload' : 'open');
            $self->_ui_end('card');
        }, session => $s->{id}, tab => 'chat');
    }
    $self->_ui_end('section');
    return;
}

1;
