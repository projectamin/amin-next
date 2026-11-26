package Amin::AI::Provider::Stub;
use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'Amin::AI::Provider::Base';

# ═══════════════════════════════════════════════════════════════════════════
# Deterministic, offline.  Emits a fake artifact across two poll steps so
# the submit → poll → emit-update path can be exercised with no network and
# no keys.  Never selected unless the profile asks for api="stub".
# ═══════════════════════════════════════════════════════════════════════════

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
    my @msgs = @{ $req{messages} || [] };
    my ($last) = grep { ($_->{role} // '') eq 'user' } reverse @msgs;
    (my $said = $last ? $last->{content} : '') =~ s/\s+/ /g;
    $said = substr($said, 0, 120) . '...' if length $said > 120;
    my $text = '**stub reply** — you said: ' . ($said || '(nothing)')
        . "\n\nAdd a key in API to reach a real model.";
    my $on_text = $req{on_text};
    if ($on_text) {
        my $full = '';
        for my $chunk ($text =~ /(.{1,24})/gs) {
            $full .= $chunk;
            $on_text->($chunk, $full);
        }
    }
    return { ok => 1, text => $text, model => $req{model} // '' };
}

1;
