package Amin::AI::Chat::Prompt;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_p);
use Amin::AI::App::Store;
use Amin::AI::App::Workspace;

# <app:prompt text= model= agent= session= csrf=/> — the workspace's one form.
# An agent is a named role and model from the roster; a chat model comes from
# discovery.  The text is a draft (what was typed before a refusal).
sub render ($self, $a) {
    my $p      = Amin::AI::App::Store->provider;
    my $models = Amin::AI::App::Store->chat_catalog->{models} // [];
    my $agents = Amin::AI::App::Store->roster;
    my $model  = length($a->{model} // '') ? $a->{model} : ($p->{chat} // '');
    my $agent  = $a->{agent} // '';

    $self->_ui_start('card', id => 'prompt');
    $self->_form('chat.send', sub {
        $self->_row('Message', _p('text'), $a->{text}, type => 'multiline', lines => 3,
            placeholder => 'Ask, plan, or paste an error...');
        $self->_hidden(_p('session'), $a->{session} // '');
        $self->_ui_start('hstack');
        $self->_ui_start('hstack');
        if (@$agents) {
            $self->_ui_start('vstack');
            $self->_label('Agent');
            $self->_select(_p('agent'), $agent,
                [ [ '', 'no agent' ], map { [ $_->{name}, $_->{name} ] } @$agents ]);
            $self->_ui_end('vstack');
        }
        if (@$models) {
            $self->_ui_start('vstack');
            $self->_label('Model');
            $self->_select(_p('model'), $model,
                [ map { [ $_->{id}, $_->{name} ] } @$models ]);
            $self->_ui_end('vstack');
        }
        $self->_ui_end('hstack');
        $self->_ui_start('hstack');
        my $ws = Amin::AI::App::Workspace->peek($a->{session} // '');
        if ($ws && length $ws->{err}) {
            $self->_label($ws->{err});
        }
        elsif ($ws) {
            $self->_label(join ' · ', 'tools on',
                $ws->{kind} eq 'project' ? 'project ' . $ws->{name} : 'scratch folder');
        }
        if ($agent && (my $ag = Amin::AI::App::Store->agent($agent))) {
            $self->_label(join ' · ', grep { length }
                'agent ' . $ag->{name}, $ag->{model} // '');
        }
        elsif (!@$models) {
            $self->_label('No chat models discovered — save a key in API.');
        }
        $self->_button('send');
        $self->_ui_end('hstack');
        $self->_ui_end('hstack');
    });
    $self->_ui_end('card');
    return;
}

1;
