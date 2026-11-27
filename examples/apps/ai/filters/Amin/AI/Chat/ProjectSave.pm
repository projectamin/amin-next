package Amin::AI::Chat::ProjectSave;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use Amin::AI::App::Store;

# <app:project-save path=/> — declare the directory a chat works in.  The path
# is explicit and absolute; an empty path closes the project, and every chat
# falls back to its own scratch folder.
sub apply ($self, $a) {
    return Amin::AI::App::Store->set_project($a->{path});
}

1;
