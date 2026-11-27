package Amin::AI::Chat::Run;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use JSON::PP;
use Amin::AI::App::Store;
use Amin::AI::App::Workspace;
use Amin::AI::Chat::Sink;
use Amin::AI::Tools;

# One chat turn: build a concrete ai:chat profile from the saved provider and
# the session's history, run it through the machine in this process, and record
# both messages.  The profile is a string that carries the provider key; it is
# never written anywhere and never reaches the page stream.  The reply streams
# to the caller as it arrives so the page can paint it.
#
# With a workspace bound the turn becomes a loop: the model may call read-only
# tools, whose results go back as tool turns; write, patch and exec stop the
# loop and wait on an approval.  The round cap keeps a model that keeps calling
# tools from holding the request open forever.  The workspace is the declared
# project, or the chat's own scratch folder until a project is declared.

use constant AMIN_NS => 'http://projectamin.org/ns/2026/';
use constant AI_NS   => 'http://projectamin.org/ns/ai/1';
use constant TIMEOUT => 180;
use constant LIMIT   => 16384;    # one message
use constant TURNS   => 24;       # history depth
use constant WINDOW  => 49152;    # history bytes, oldest dropped first
use constant ROUNDS  => 6;        # tool rounds per turn

# The default voice; a chosen agent's role replaces it.
use constant SYSTEM => 'You are Amin, a terse, practical pair-programmer. '
    . "Answer in the user's language. Use Markdown; put code in fenced blocks.";

use constant TOOL_GUIDE => "\n\nYou can call the workspace tools. Paths are "
    . 'relative to the workspace root; read before you write, and keep edits '
    . 'small. Writes, patches and commands wait for the user to approve them.';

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

    my $ws = Amin::AI::App::Workspace->open($sid);
    return { err => $ws->{err}, session => $sid } if $ws && length $ws->{err};
    my $jail     = $ws ? $ws->{tools} : undef;
    my $tools_on = $jail ? 1 : 0;
    $system .= TOOL_GUIDE if $tools_on;

    my $added = Amin::AI::App::Store->append_message($sid, role => 'user', text => $text);
    return { %$added, session => $sid } if $added->{err};

    my $sess = Amin::AI::App::Store->session($sid) // { messages => [] };
    my @msgs = _history(@{ $sess->{messages} // [] });
    my @decl = $tools_on ? @{ $jail->declarations } : ();

    my @notes;
    my $all_reasoning = '';
    for my $round (1 .. ($tools_on ? ROUNDS : 1)) {
        my $xml = _xml(
            p => $p, key => $key, model => $model, system => $system,
            messages => \@msgs, tools => \@decl,
        );
        my $run = _dispatch($xml, $f{on_text}, $f{on_reasoning});
        return { err => _redact($run->{error}, $key), session => $sid } if $run->{error};

        my $sink = $run->{sink};
        my $res  = $sink->{res} // {};
        if (($res->{kind} // '') eq 'error') {
            my $m = $res->{msg} // 'chat turn refused';
            return { err => _redact($m, $key), session => $sid };
        }
        my $reply = $sink->{text} // '';
        $reply = $res->{text} // '' unless length $reply;
        my $think = $sink->{reasoning} // '';
        $think = $res->{reasoning} // '' unless length $think;
        $all_reasoning .= $think if length $think;
        my $calls = $sink->{calls} // [];

        if (!@$calls || !$tools_on) {
            return { err => 'The model returned nothing.', session => $sid }
                unless length $reply;
            my $saved = Amin::AI::App::Store->append_message($sid,
                role => 'assistant', text => $reply, model => $model);
            return { err => $saved->{err}, session => $sid } if $saved->{err};
            Amin::AI::App::Store->remember_model($model, kind => 'chat');
            return {
                ok => 1, session => $sid, text => $reply, model => $model,
                reasoning => $all_reasoning,
                agent => ($agent ? $agent->{name} : ''), notes => \@notes,
            };
        }

        # The model asked for tools: record the request, run what may run,
        # and hand the results back on the next round.
        my $saved = Amin::AI::App::Store->append_message($sid,
            role => 'assistant', text => $reply, model => $model, calls => $calls);
        return { err => $saved->{err}, session => $sid } if $saved->{err};
        push @msgs, { role => 'assistant', content => $reply, calls => $calls };

        my @pending;
        for my $c (@$calls) {
            my $name = $c->{name} // '';
            my $args = _args($c->{args});
            my %note = (name => $name, target => Amin::AI::Tools->target($name, $args),
                        call => $c->{id} // '');
            if (!length $name) {
                push @notes, { %note, ok => 0, text => 'The model asked for an unnamed tool.' };
                next;
            }
            if (Amin::AI::Tools->needs_approval($name)) {
                my $ap = Amin::AI::App::Store->add_approval(
                    tool    => $name,
                    target  => Amin::AI::Tools->target($name, $args),
                    summary => Amin::AI::Tools->summary($name, $args),
                    session => $sid,
                    call    => $c->{id},
                    args    => $c->{args},
                    root    => $ws->{path},
                );
                if ($ap->{ok}) {
                    push @pending, { %note, approval => $ap->{id} };
                }
                else {
                    push @notes, { %note, ok => 0, text => $ap->{err} // 'Could not record the approval.' };
                }
                next;
            }
            my $r = $jail->run(name => $name, args => $args);
            my $out = $r->{text} // '';
            Amin::AI::App::Store->append_message($sid,
                role => 'tool', text => $out, call_id => $c->{id}, name => $name);
            push @msgs, { role => 'tool', call_id => $c->{id}, name => $name, content => $out };
            push @notes, { %note, ok => ($r->{ok} ? 1 : 0), text => $out };
        }
        if (@pending) {
            Amin::AI::App::Store->remember_model($model, kind => 'chat');
            return {
                ok => 1, waiting => 1, session => $sid, text => $reply,
                model => $model, reasoning => $all_reasoning,
                agent => ($agent ? $agent->{name} : ''),
                notes => \@notes, pending => \@pending,
            };
        }
    }
    return {
        err => 'The model kept calling tools without finishing (' . ROUNDS . ' rounds).',
        session => $sid,
    };
}

sub _args ($json) {
    return {} unless defined $json && length $json;
    my $a = eval { JSON::PP->new->utf8->decode($json) };
    return ref $a eq 'HASH' ? $a : { _raw => "$json" };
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
    return map {
        my $m = $_;
        if (($m->{role} // '') eq 'tool') {
            { role => 'tool', name => $m->{name} // '',
              call_id => $m->{call} // '', content => $m->{text} // '' };
        }
        elsif ($m->{calls} && @{ $m->{calls} }) {
            { role => 'assistant', content => $m->{text} // '', calls => $m->{calls} };
        }
        else {
            { role => $m->{role}, content => $m->{text} // '' };
        }
    } @keep;
}

sub _xml (%v) {
    my $p = $v{p};
    my $pa = join ' ', map {
        my $x = $p->{$_} // '';
        length $x ? qq{$_="} . _esc($x) . '"' : ()
    } qw(id api base);
    $pa .= ' key="' . _esc($v{key}) . '"' if length $v{key};

    my $body = '';
    my @tools = @{ $v{tools} // [] };
    if (@tools) {
        $body .= "        <ai:tools>\n";
        for my $t (@tools) {
            my $schema = JSON::PP->new->canonical->utf8->encode(
                $t->{parameters} // { type => 'object', properties => {} });
            $body .= '          <ai:tool name="' . _esc($t->{name}) . '" description="'
                . _esc($t->{description}) . '" schema="' . _esc($schema) . qq{"/>\n};
        }
        $body .= "        </ai:tools>\n";
    }
    $body .= '        <ai:system>' . _esc($v{system}) . "</ai:system>\n" if length $v{system};
    for my $m (@{ $v{messages} }) {
        my $role  = $m->{role} // 'user';
        my $text  = $m->{content} // '';
        my @calls = @{ $m->{calls} // [] };
        next unless length $text || @calls;
        my $open = '        <ai:message role="' . _esc($role) . '"';
        $open .= ' call="' . _esc($m->{call_id}) . '"'
            if $role eq 'tool' && length($m->{call_id} // '');
        if (@calls) {
            $body .= $open . ">\n";
            $body .= '          ' . _esc($text) . "\n" if length $text;
            for my $c (@calls) {
                $body .= '          <ai:call id="' . _esc($c->{id} // '')
                    . '" name="' . _esc($c->{name} // '') . '">'
                    . _esc($c->{args} // '{}') . "</ai:call>\n";
            }
            $body .= "        </ai:message>\n";
        }
        else {
            $body .= $open . '>'
                . _esc($text) . "</ai:message>\n";
        }
    }

    return qq{<?xml version="1.0" encoding="UTF-8"?>\n}
        . '<amin:profile xmlns:amin="' . AMIN_NS . '" xmlns:ai="' . AI_NS . qq{">\n}
        . "  <ai:provider $pa>\n"
        . '    <ai:model id="amin-chat" upstream="' . _esc($v{model}) . qq{" kind="chat">\n}
        . "      <ai:chat>\n$body      </ai:chat>\n"
        . "    </ai:model>\n  </ai:provider>\n</amin:profile>\n";
}

sub _dispatch ($xml, $on_text, $on_reasoning = undef) {
    my $sink = Amin::AI::Chat::Sink->new(
        on_text      => $on_text,
        on_reasoning => $on_reasoning,
    );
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

# one line for a live turn: what the hop is doing, how much has arrived.
# Thoughts count as progress before the first answer character lands.
sub progress_line ($class, $chars, $secs, $think = 0) {
    my $size = sub ($n) {
        $n >= 1024 ? sprintf('%.1f KB', $n / 1024) : ($n . ' chars');
    };
    my $state = $chars > 0 ? 'writing' : 'thinking';
    my $n = $chars > 0 ? $chars : $think;
    return join ' · ', $state, ($n > 0 ? $size->($n) : ()), ($secs . 's');
}

1;
