package Amin::AI::Chat::ApprovalResolve;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::App::Effect';
use JSON::PP;
use Amin::AI::App::Store;
use Amin::AI::Tools;

# <app:approval-resolve id= decision=/> — record the user's answer to a pending
# tool gate.  Approval is the moment the tool runs: a write, a patch or an
# exec executes here inside the jail the gate recorded (exec still behind the
# sandbox), and its result is appended to the session as the tool turn the
# model was waiting for.  Denial records that too, so the transcript says why
# nothing happened.
sub apply ($self, $a) {
    my $r = Amin::AI::App::Store->resolve_approval($a->{id}, $a->{decision});
    return $r if $r->{err};

    my $ap = Amin::AI::App::Store->approval($a->{id});
    return $r unless $ap && length($ap->{session} // '');

    my $approved = ($ap->{state} // '') eq 'approved';
    my $out;
    if ($approved) {
        my $args = eval { JSON::PP->new->utf8->decode($ap->{args} // '') };
        $args = {} unless ref $args eq 'HASH';
        my $jail = Amin::AI::Tools->at($ap->{root});
        if (!$jail) {
            $out = 'The workspace this gate named is gone; nothing ran.';
        }
        else {
            my $run = $jail->run(name => $ap->{tool}, args => $args);
            $out = $run->{text} // '';
            $out = 'The tool returned nothing.' unless length $out;
        }
    }
    else {
        $out = 'Denied by the user; the tool did not run.';
    }
    Amin::AI::App::Store->append_message($ap->{session},
        role => 'tool', text => $out, call_id => $ap->{call}, name => $ap->{tool});

    my $tail = $approved ? 'Send “continue” to let the model pick it up.' : '';
    return { %$r, notice => ucfirst($ap->{state}) . " $ap->{tool}. $tail" };
}

1;
