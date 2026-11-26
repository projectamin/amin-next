package Amin::AI::Chat::Activity;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AXA::UI::Base qw(_p _short);
use Amin::AI::App::Store;

# <app:activity csrf=/> — what the workspace is waiting on: one approval gate
# per pending decision.  Each gate carries the decision as two forms, so the
# page answers in place; a resolved gate leaves the list on the next page.
sub render ($self, $a) {
    my $pending = Amin::AI::App::Store->approvals('pending');
    $self->_ui_start('section', id => 'activity', title => 'Approvals');
    if (!@$pending) {
        $self->_label('Nothing is waiting on you.');
        $self->_ui_end('section');
        return;
    }
    for my $ap (@$pending) {
        my $title = _short($ap->{target} || $ap->{tool}, 64);
        $self->_ui_start('gate',
            id => $ap->{id}, title => $title, state => 'pending', kind => $ap->{tool});
        $self->_markdown($ap->{summary}) if length($ap->{summary} // '');
        $self->_ui_start('hstack');
        for my $d ([ approved => 'approve' ], [ denied => 'deny' ]) {
            $self->_form('approval.resolve', sub {
                $self->_hidden(_p('id'), $ap->{id});
                $self->_hidden(_p('decision'), $d->[0]);
                $self->_button($d->[1]);
            });
        }
        $self->_ui_end('hstack');
        $self->_ui_end('gate');
    }
    $self->_ui_end('section');
    return;
}

1;
