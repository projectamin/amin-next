package Amin::AI::Provider::Stub;
use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::AI::Provider::Base';

use JSON::PP;

# ═══════════════════════════════════════════════════════════════════════════
# Deterministic, offline.  Emits a fake artifact across two poll steps so
# the submit → poll → emit-update path can be exercised with no network and
# no keys.  Never selected unless the profile asks for api="stub".
# ═══════════════════════════════════════════════════════════════════════════

# Scripted tool turns for tests and demos: each chat call shifts one step,
# either { text => …, calls => [ { name, args } ] } or plain text.
our $SCRIPT;
our $SEQ = 0;

sub submit ($self, $req) {
    return { state => 'running', handle => 'stub-1', progress => 0,
             model => $req->{model} // '' };
}

sub has_hop   ($self) { 1 }
sub poll_delay ($self) { 0 }

# Offline discovery: one deterministic model per kind so the settings→models
# flow works with no network, exactly as submit/poll does.
sub list_models ($self) {
    return { ok => 1, obj => { data => [
        { id => 'stub-music', name => 'Stub Music', kind => 'music' },
        { id => 'stub-chat',  name => 'Stub Chat',  kind => 'chat'  },
    ] } };
}

sub poll ($self, $job) {
    my $p = ($job->{progress} // 0) + 50;
    return { %$job, progress => $p } if $p < 100;
    my $bytes = "STUBAUDIO:" . ($job->{model} // '') . ':' . ('x' x 64);
    return { %$job, state => 'done', progress => 100, mime => 'audio/stub', audio => $bytes };
}

# Offline chat: the same deterministic answer the composer can show with no
# provider at all, streamed in a few chunks so the live paint is exercised.
sub chat ($self, %req) {
    my $step = ref $SCRIPT eq 'ARRAY' && @$SCRIPT ? shift @$SCRIPT : undef;

    my $text;
    if (ref $step eq 'HASH') {
        $text = $step->{text} // '';
    }
    else {
        my @msgs = @{ $req{messages} || [] };
        my ($last) = grep { ($_->{role} // '') eq 'user' } reverse @msgs;
        (my $said = $last ? $last->{content} : '') =~ s/\s+/ /g;
        $said = substr($said, 0, 120) . '...' if length $said > 120;
        # a tool result coming back is the turn to answer
        my ($tool) = grep { ($_->{role} // '') eq 'tool' } reverse @msgs;
        if ($tool) {
            (my $out = $tool->{content} // '') =~ s/\s+\z//;
            $out = substr($out, 0, 300) . '...' if length $out > 300;
            $text = '**stub reply** — I read the tool result: ' . $out;
        }
        else {
            $text = '**stub reply** — you said: ' . ($said || '(nothing)')
                . "\n\nAdd a key in API to reach a real model.";
        }
    }

    my @calls;
    if (ref $step eq 'HASH' && ref $step->{calls} eq 'ARRAY') {
        for my $c (@{ $step->{calls} }) {
            next unless ref $c eq 'HASH' && length($c->{name} // '');
            my $args = $c->{args};
            push @calls, {
                id   => $c->{id} // sprintf('stub-call-%d', ++$SEQ),
                name => $c->{name},
                args => ref $args ? JSON::PP->new->utf8->encode($args) : ($args // '{}'),
            };
        }
    }

    my $on_text      = $req{on_text};
    my $on_reasoning = $req{on_reasoning};
    my $reasoning = ref $step eq 'HASH' ? ($step->{reasoning} // '') : '';
    if ($on_reasoning && length $reasoning) {
        my $full = '';
        for my $chunk ($reasoning =~ /(.{1,24})/gs) {
            $full .= $chunk;
            $on_reasoning->($chunk, $full);
        }
    }
    if ($on_text && length $text) {
        my $full = '';
        for my $chunk ($text =~ /(.{1,24})/gs) {
            $full .= $chunk;
            $on_text->($chunk, $full);
        }
    }
    return { ok => 1, text => $text, reasoning => $reasoning,
             calls => \@calls, model => $req{model} // '' };
}

1;
