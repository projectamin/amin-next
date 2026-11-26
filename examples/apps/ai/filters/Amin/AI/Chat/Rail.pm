package Amin::AI::Chat::Rail;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_short);
use Amin::AI::App::Store;
use Amin::AI::Tools;

# <app:rail session= csrf=/> — the left pane: start a chat, see the project the
# tools are confined to, and pick a conversation, newest first with the open one
# marked.  Opening a chat is a GET: the session id is in the URL and the page
# reads it back.
sub render ($self, $a) {
    my $cur = $a->{session} // '';
    my $list = Amin::AI::App::Store->sessions(20);

    $self->_form('session.new', sub { $self->_button('New chat') });

    if (my $p = Amin::AI::Tools->project) {
        $self->_ui_start('section', id => 'project', title => 'Project');
        $self->_ui_start('card');
        $self->_ui_start('hstack');
        $self->_badge('◆');
        $self->_label($p->{name});
        $self->_ui_end('hstack');
        $self->_label(join ' · ',
            $p->{files} . ($p->{files} == 1 ? ' file' : ' files'),
            $p->{dirs}  . ($p->{dirs}  == 1 ? ' dir'  : ' dirs'));
        $self->_label($p->{path});
        $self->_ui_end('card');
        $self->_ui_end('section');
    }

    $self->_ui_start('section', id => 'sessions', title => 'Chats');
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
