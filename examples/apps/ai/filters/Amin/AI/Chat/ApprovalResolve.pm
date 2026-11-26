package Amin::AI::Chat::ApprovalResolve;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use Amin::AI::App::Store;

# <app:approval-resolve id= decision=/> — record the user's answer to a pending
# tool gate.  The tool side (later) reads the state; the page just reports it.
sub apply ($self, $a) {
    return Amin::AI::App::Store->resolve_approval($a->{id}, $a->{decision});
}

1;
