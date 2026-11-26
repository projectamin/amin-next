package Amin::AI::Chat::SessionNew;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use Amin::AI::App::Store;

# <app:session-new/> — start a chat and make it the one the page opens.  The
# new id rides back on the result so the page request that follows renders it.
sub apply ($self, $a) {
    return Amin::AI::App::Store->new_session;
}

sub result_extra ($self, $a, $res) {
    return $res->{ok} ? (session => $res->{session}) : ();
}

1;
