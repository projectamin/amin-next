package Amin::AI::Chat::Run;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use Amin::AI::App::Store;
use Amin::AI::Chat::Sink;

# One chat turn: build a concrete ai:chat profile from the saved provider and
# the session's history, run it through the machine in this process, and record
# both messages.  The profile is a string that carries the provider key; it is
# never written anywhere and never reaches the page stream.  The reply streams
# to the caller as it arrives so the page can paint it.

use constant AMIN_NS => 'http://projectamin.org/ns/2026/';
use constant AI_NS   => 'http://projectamin.org/ns/ai/1';
use constant TIMEOUT => 180;
use constant LIMIT   => 16384;    # one message
use constant TURNS   => 24;       # history depth
use constant WINDOW  => 49152;    # history bytes, oldest dropped first

# The default voice; a chosen agent's role replaces it.
use constant SYSTEM => 'You are Amin, a terse, practical pair-programmer. '
    . "Answer in the user's language. Use Markdown; put code in fenced blocks.";

our $DISPATCH;   # test hook: ($mode, $xml, $handler)

sub _esc ($s) {
    $s //= '';
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
    return $s;
}

sub _norm ($s) {
    $s //= '';
    $s =~ s/\r\n?/\n/g;
    $s =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F]//g;
    $s =~ s/\A\s+|\s+\z//g;
    return $s;
}

sub send ($class, %f) {
    return { err => 'HOME is not set; nowhere to keep chats.' } unless Amin::AI::App::Store->ready;
    my $text = _norm($f{text});
    return { err => 'Type a message.' } unless length $text;
    return { err => 'That message is too long (16 KB).' } if length($text) > LIMIT;

    my $p = Amin::AI::App::Store->provider;
    return { err => 'Set a provider in API first.' } unless length $p->{id};
    my $key = Amin::AI::App::Store->key;
    return { err => 'Add a key in API first.' }
        if !length $key && ($p->{api} // '') ne 'stub';

    my $agent = length($f{agent} // '') ? Amin::AI::App::Store->agent($f{agent}) : undef;
    my $system = $agent && length($agent->{role} // '') ? $agent->{role} : SYSTEM;

    # The posted model must be one discovery found for this provider; an
    # agent's own model wins, then the saved chat selection.
    my $cat = Amin::AI::App::Store->chat_catalog;
    my @known = map { $_->{id} } @{ $cat->{models} // [] };
    my $model = _norm($f{model});
    $model = $agent->{model} // '' if $agent && length($agent->{model} // '');
    $model = $p->{chat} // '' unless length $model;
    return { err => 'Choose a chat model.' } unless length $model;
    if (@known && !grep { $_ eq $model } @known) {
        return { err => 'That model is not in the discovered catalog; pick one in the composer.' };
    }

    my $sid = _norm($f{session});
    $sid = Amin::AI::App::Store->ensure_session
        unless length $sid && Amin::AI::App::Store->session($sid);
    return { err => 'Could not open a chat session.' } unless length $sid;

    my $added = Amin::AI::App::Store->append_message($sid, role => 'user', text => $text);
    return { %$added, session => $sid } if $added->{err};

    my $sess = Amin::AI::App::Store->session($sid) // { messages => [] };
    my @msgs = _history(@{ $sess->{messages} // [] });

    my $xml = _xml(
        p => $p, key => $key, model => $model, system => $system, messages => \@msgs,
    );
    my $run = _dispatch($xml, $f{on_text});
    return { err => _redact($run->{error}, $key), session => $sid } if $run->{error};

    my $sink = $run->{sink};
    my $res  = $sink->{res} // {};
    if (($res->{kind} // '') eq 'error') {
        my $m = $res->{msg} // 'chat turn refused';
        return { err => _redact($m, $key), session => $sid };
    }
    my $reply = $sink->{text} // '';
    $reply = $res->{text} // '' unless length $reply;
    return { err => 'The model returned nothing.', session => $sid } unless length $reply;

    my $saved = Amin::AI::App::Store->append_message($sid,
        role => 'assistant', text => $reply, model => $model);
    return { err => $saved->{err}, session => $sid } if $saved->{err};
    Amin::AI::App::Store->remember_model($model, kind => 'chat');
    return {
        ok => 1, session => $sid, text => $reply, model => $model,
        agent => ($agent ? $agent->{name} : ''),
    };
}

# The tail of the conversation: the last TURNS messages, and never more than
# WINDOW bytes of content (oldest dropped first).
sub _history (@msgs) {
    my @tail = @msgs > TURNS ? @msgs[-TURNS .. -1] : @msgs;
    my $total = 0;
    my @keep;
    for my $m (reverse @tail) {
        my $n = length($m->{text} // '');
        last if $total + $n > WINDOW && @keep;
        $total += $n;
        unshift @keep, $m;
    }
    return map { { role => $_->{role}, content => $_->{text} // '' } } @keep;
}

sub _xml (%v) {
    my $p = $v{p};
    my $pa = join ' ', map {
        my $x = $p->{$_} // '';
        length $x ? qq{$_="} . _esc($x) . '"' : ()
    } qw(id api base);
    $pa .= ' key="' . _esc($v{key}) . '"' if length $v{key};

    my $body = '';
    $body .= '        <ai:system>' . _esc($v{system}) . "</ai:system>\n" if length $v{system};
    for my $m (@{ $v{messages} }) {
        next unless length($m->{content} // '');
        $body .= '        <ai:message role="' . _esc($m->{role}) . qq{">}
            . _esc($m->{content}) . "</ai:message>\n";
    }

    return qq{<?xml version="1.0" encoding="UTF-8"?>\n}
        . '<amin:profile xmlns:amin="' . AMIN_NS . '" xmlns:ai="' . AI_NS . qq{">\n}
        . "  <ai:provider $pa>\n"
        . '    <ai:model id="amin-chat" upstream="' . _esc($v{model}) . qq{" kind="chat">\n}
        . "      <ai:chat>\n$body      </ai:chat>\n"
        . "    </ai:model>\n  </ai:provider>\n</amin:profile>\n";
}

sub _dispatch ($xml, $on_text) {
    my $sink = Amin::AI::Chat::Sink->new(on_text => $on_text);
    my $timeout = 0;
    my $ok = eval {
        local $SIG{ALRM} = sub { $timeout = 1; die "timeout\n" };
        alarm TIMEOUT;
        if ($DISPATCH) { $DISPATCH->('render', $xml, $sink) }
        else {
            require Amin::Machine::Dispatcher;
            # render: a chat turn is read-only wherever it runs.
            Amin::Machine::Dispatcher->run(
                mode => 'render', source_xml => $xml, Handler => $sink,
                late_filters_enable => { map => 0, ui => 0 },
            );
        }
        alarm 0;
        1;
    };
    alarm 0;
    return { error => 'chat turn timed out after ' . TIMEOUT . 's' } if $timeout;
    if (!$ok) {
        (my $why = $@ || 'unknown error') =~ s/\s+\z//;
        return { error => "chat turn failed: $why" };
    }
    return { sink => $sink->result };
}

sub _redact ($s, $key) {
    $s //= '';
    $s =~ s/\Q$key\E/[key]/g if length $key;
    $s =~ s/\s+/ /g;
    return $s;
}

# one line for a live turn: what the hop is doing, how much has arrived
sub progress_line ($class, $chars, $secs) {
    my $state = $chars > 0 ? 'writing' : 'thinking';
    my $size = $chars >= 1024 ? sprintf('%.1f KB', $chars / 1024) : ($chars . ' chars');
    return join ' · ', $state, ($chars > 0 ? $size : ()), ($secs . 's');
}

1;
