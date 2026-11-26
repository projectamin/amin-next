package Amin::AI::Chat::TeamDelete;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use Amin::AI::App::Store;

# <app:team-delete name=/> — remove an agent; chats it took part in keep their
# record, since the transcript stored the text.
sub apply ($self, $a) {
    return Amin::AI::App::Store->delete_agent($a->{name});
}

1;
