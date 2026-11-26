package Amin::AI::Chat::Team;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_p);
use Amin::AI::App::Store;

# <app:team csrf=/> — the roster: named agents, each a model and a role.  The
# role is the system prompt when the agent is picked in the composer, so a
# team is what gives one workspace several working voices.
sub render ($self, $a) {
    my $roster = Amin::AI::App::Store->roster;
    my $models = Amin::AI::App::Store->chat_catalog->{models} // [];

    $self->_ui_start('section', id => 'team', title => 'Team');
    if (!@$roster) {
        $self->_label('No agents yet.');
    }
    for my $ag (@$roster) {
        $self->_ui_start('card');
        $self->_ui_start('hstack');
        $self->_badge('@');
        $self->_label($ag->{name});
        $self->_label(length($ag->{model} // '') ? $ag->{model} : 'no model');
        $self->_form('team.delete', sub {
            $self->_hidden(_p('name'), $ag->{name});
            $self->_button('remove');
        });
        $self->_ui_end('hstack');
        $self->_markdown($ag->{role}) if length($ag->{role} // '');
        $self->_ui_end('card');
    }

    $self->_ui_start('card');
    $self->_label('New agent');
    $self->_form('team.save', sub {
        $self->_row('Name', _p('name'), '', placeholder => 'Reviewer');
        if (@$models) {
            $self->_ui_start('vstack');
            $self->_label('Model');
            $self->_select(_p('model'), '',
                [ map { [ $_->{id}, $_->{name} ] } @$models ]);
            $self->_ui_end('vstack');
        }
        else {
            $self->_row('Model', _p('model'), '', placeholder => 'model id');
        }
        $self->_row('Role', _p('role'), '', type => 'multiline', lines => 3,
            placeholder => 'You review diffs for correctness and point at the line.');
        $self->_button('add agent');
    });
    $self->_ui_end('card');
    $self->_ui_end('section');
    return;
}

1;
