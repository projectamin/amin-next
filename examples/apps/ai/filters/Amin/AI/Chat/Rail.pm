package Amin::AI::Chat::Rail;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_short _p);
use Amin::AI::App::Store;
use Amin::AI::App::Workspace;

# <app:rail session= csrf=/> — the left pane: start a chat, see the directory
# the tools are held to, and pick a conversation, newest first with the open one
# marked.  Opening a chat is a GET: the session id is in the URL and the page
# reads it back.  The project is declared here by an explicit path; until it is,
# each chat works in its own scratch folder.
sub render ($self, $a) {
    my $cur  = $a->{session} // '';
    my $list = Amin::AI::App::Store->sessions(20);
    my $decl = Amin::AI::App::Store->project;
    my $ws   = Amin::AI::App::Workspace->peek($cur);
    my $info = $ws && $ws->{tools} ? $ws->{tools}->project : undef;

    $self->_form('session.new', sub { $self->_button('New chat') });

    $self->_ui_start('section', id => 'project', title => 'Project');
    $self->_ui_start('card');
    $self->_ui_start('hstack');
    $self->_badge($decl ? '◆' : '◇');
    $self->_label($decl ? $decl->{name} : 'Scratch');
    $self->_ui_end('hstack');
    if ($info) {
        $self->_label(join ' · ',
            $info->{files} . ($info->{files} == 1 ? ' file' : ' files'),
            $info->{dirs}  . ($info->{dirs}  == 1 ? ' dir'  : ' dirs'));
    }
    if ($ws) {
        $self->_label($ws->{kind} eq 'project' ? _tail_path($ws->{path}) : $ws->{path} =~ s{\A.*/}{}r);
    }
    if ($decl) {
        $self->_label('The folder is missing; tools are off until it is back.')
            if $decl->{missing};
        $self->_form('project.save', sub {
            $self->_hidden(_p('path'), '');
            $self->_button('close project');
        });
    }
    else {
        $self->_label('This chat works in its own folder until you open a project.');
    }
    $self->_ui_end('card');

    $self->_form('project.save', sub {
        $self->_row('Open project', _p('path'), '', placeholder => '/Users/you/code/project');
        $self->_button('open');
    });
    $self->_ui_end('section');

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

# A card is narrow: keep the last segments of a long project path, so the
# label wraps once instead of being chopped at the card edge.
sub _tail_path ($path, $max = 26) {
    return $path if length $path <= $max;
    my @seg = grep { length } split m{/}, $path;
    my $out = '';
    for my $s (reverse @seg) {
        my $next = length $out ? "$s/$out" : $s;
        last if length($next) + 2 > $max;
        $out = $next;
    }
    return length $out ? '…/' . $out : '…';
}

1;
