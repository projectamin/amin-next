package Amin::AI::Chat::TeamSave;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use Amin::AI::App::Store;

# <app:team-save name= model= role=/> — write one agent to the roster.  Saving
# an existing name updates it, so the same element edits and creates.
sub apply ($self, $a) {
    return Amin::AI::App::Store->save_agent(%$a);
}

1;
