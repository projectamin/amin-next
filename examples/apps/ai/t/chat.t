#!/usr/bin/env perl
# The workspace: store, run, and each surface element's output.
use v5.38;
use warnings;
use utf8;
use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use Cwd ();
use FindBin;
use lib "$FindBin::Bin/../filters";

my $home = tempdir(CLEANUP => 1);
$ENV{HOME} = $home;
$ENV{AMIN_APP_PROFILE} = 'ai';   # the full product

require Amin::AI::App::Store;
require Amin::AI::App::Workspace;
require Amin::AI::Chat::Run;
require Amin::AI::App::Page;
for my $c (qw(Rail Transcript Prompt Chat Activity Team SessionNew TeamSave TeamDelete
              ApprovalResolve Files ProjectSave)) {
    require "Amin/AI/Chat/$c.pm";
}
for my $c (qw(Header Composer Library Make)) { require "Amin/AI/Music/$c.pm" }

my $Store = 'Amin::AI::App::Store';
my $MU = 'urn:projectamin:app:ai';
my $AI = 'http://projectamin.org/ns/ai/1';

{
    package Rec;
    sub new { bless { ev => [] }, shift }
    sub start_element { my ($s, $e) = @_; push @{ $s->{ev} }, [ start => $e->{LocalName}, { map { ($_->{LocalName} => $_->{Value}) } values %{ $e->{Attributes} // {} } } ] }
    sub end_element   { my ($s, $e) = @_; push @{ $s->{ev} }, [ end => $e->{LocalName} ] }
    sub characters    { my ($s, $c) = @_; push @{ $s->{ev} }, [ text => $c->{Data} ] }
    sub starts { my ($s, $n) = @_; grep { $_->[0] eq 'start' && $_->[1] eq $n } @{ $s->{ev} } }
    sub all    { join "\n", map { join ' ', map { ref $_ ? join(',', %$_) : $_ } @$_ } @{ $_[0]{ev} } }
}
sub ev { my ($ns, $ln, %at) = @_; +{ NamespaceURI => $ns, LocalName => $ln, Name => $ln, Attributes => {
    map { ("{}$_" => { LocalName => $_, Name => $_, Value => $at{$_} }) } keys %at } } }
sub run { my ($class, $name, %at) = @_;
    my $rec = Rec->new; my $f = $class->new(Handler => $rec, Element => $name);
    $f->start_element(ev($MU, $name, %at)); $f->end_element(ev($MU, $name)); return $rec }

sub slurp { open my $fh, '<:raw', shift or return ''; local $/; my $s = <$fh>; $s // '' }

sub fake_reply {
    my ($text) = @_;
    return sub {
        my ($mode, $xml, $h) = @_;
        ($main::seen_mode, $main::seen_xml) = ($mode, $xml);
        $h->start_element(ev($AI, 'stream', channel => 'response'));
        $h->characters({ Data => $text });
        $h->end_element(ev($AI, 'stream'));
        $h->start_element(ev($AI, 'result', kind => 'message', text => $text));
        $h->end_element(ev($AI, 'result'));
    };
}

# ── a turn is refused before the hop until there is something to send ──
like(Amin::AI::Chat::Run->send(text => '  ')->{err}, qr/Type a message/, 'an empty message is refused');
like(Amin::AI::Chat::Run->send(text => 'hi')->{err}, qr/Set a provider/, 'a provider is required');
ok $Store->save_provider(provider => 'openai')->{ok}, 'a provider saves';
like(Amin::AI::Chat::Run->send(text => 'hi')->{err}, qr/Add a key/, 'a key is required for a real provider');

# ── catalogs are per kind and independent ──
ok $Store->save_chat_catalog({ provider => 'openai', base => 'https://api.openai.com/v1',
    models => [ { id => 'chat-1', name => 'Chat One' }, { id => 'chat-2', name => 'Chat Two' } ] })->{ok},
    'a discovered chat catalog caches';
ok $Store->save_catalog({ provider => 'openai', base => 'https://api.openai.com/v1',
    models => [ { id => 'tune-1', name => 'Tune One' } ] })->{ok}, 'the music catalog is separate';
is scalar @{ $Store->chat_catalog->{models} }, 2, 'chat models read back';
is $Store->chat_catalog->{models}[0]{id}, 'chat-1', '... in order';
is scalar @{ $Store->catalog->{models} }, 1, '... and the music catalog is untouched';
like slurp("$home/.amin-ai/catalog.chat.xml"), qr/kind="chat"/, 'the chat cache is labeled';
unlike slurp("$home/.amin-ai/catalog.chat.xml"), qr/sk-/, '... and carries no key';

# ── the offline provider needs no key and answers ──
ok $Store->save_provider(provider => 'stub')->{ok}, 'the stub provider saves without a key';
ok $Store->save_chat_catalog({ provider => 'stub', base => '',
    models => [ { id => 'stub-chat', name => 'Stub Chat' } ] })->{ok}, 'the stub chat model caches';

# ── sessions: create, append, remember ──
{
    my $new = $Store->new_session;
    ok $new->{ok}, 'a chat starts';
    my $sid = $new->{session};
    is $Store->current_id, $sid, '... and becomes the open one';
    is $Store->session($sid)->{title}, 'New chat', 'a fresh chat is untitled';
    ok $Store->append_message($sid, role => 'user', text => "first line\nsecond")->{ok}, 'a message appends';
    is $Store->session($sid)->{title}, 'first line', '... and titles the chat from its first line';
    like $Store->append_message($sid, role => 'nope', text => 'x')->{err}, qr/role/, 'roles are constrained';
    is scalar @{ $Store->session($sid)->{messages} }, 1, 'the transcript holds the message';
    like $Store->select_session('../x')->{err}, qr/Unknown session/, 'a session id is path-safe';
    my $other = $Store->new_session->{session};
    ok $Store->select_session($sid)->{ok}, 'a chat can be reopened';
    is $Store->ensure_session, $sid, 'the open chat is the one the page renders';
    is scalar @{ $Store->sessions }, 2, 'both chats are listed';
    $Store->select_session($other);
    $Store->select_session($sid);
}

# ── a turn runs through the machine and records both sides ──
our ($seen_mode, $seen_xml);
my @deltas;
{
    local $Amin::AI::Chat::Run::DISPATCH = fake_reply('hello world');
    like(Amin::AI::Chat::Run->send(text => 'hi', model => 'nope')->{err},
        qr/not in the discovered catalog/, 'a model outside the catalog is refused before the hop');
    my $r = Amin::AI::Chat::Run->send(text => 'hi', model => 'stub-chat',
        on_text => sub { push @deltas, $_[0] });
    ok $r->{ok}, 'the turn succeeds';
    is $r->{text}, 'hello world', 'the streamed reply comes back whole';
    is $seen_mode, 'render', 'a chat turn is read-only, so render mode';
    is_deeply \@deltas, ['hello world'], 'the delta reaches the caller as it arrives';
    like $seen_xml, qr{<ai:message role="user">hi</ai:message>}, 'the message is in the hop profile';
    unlike $seen_xml, qr/key=/, 'the stub hop carries no key';
    my $s = $Store->session($r->{session});
    is $s->{messages}[-1]{role}, 'assistant', 'the reply is recorded';
    is $s->{messages}[-1]{model}, 'stub-chat', '... with the model that wrote it';
    is $Store->provider->{chat}, 'stub-chat', 'the used model is remembered for next time';
}
{
    local $Amin::AI::Chat::Run::DISPATCH = fake_reply('again');
    ok Amin::AI::Chat::Run->send(text => 'more')->{ok}, 'a second turn succeeds with the saved model';
    like $seen_xml, qr{<ai:message role="user">hi</ai:message>}, 'earlier turns are replayed';
    like $seen_xml, qr{<ai:message role="assistant">hello world</ai:message>}, '... both sides';
    like $seen_xml, qr{<ai:system>}, '... under the default system voice';
}
{
    # a keyed provider, so a refusal that echoes the key can be checked redacted
    ok $Store->save_provider(provider => 'openai', key => 'sk-SECRET')->{ok}, 'a keyed provider saves';
    ok $Store->save_chat_catalog({ provider => 'openai', base => 'https://api.openai.com/v1',
        models => [ { id => 'chat-1', name => 'Chat One' } ] })->{ok}, 'its chat catalog caches';
    local $Amin::AI::Chat::Run::DISPATCH = sub {
        my ($m, $x, $h) = @_;
        $h->start_element(ev($AI, 'result', kind => 'error', msg => 'bad key sk-SECRET'));
        $h->end_element(ev($AI, 'result'));
    };
    my $e = Amin::AI::Chat::Run->send(text => 'go', model => 'chat-1')->{err};
    like $e, qr/bad key/, 'a refusal says why';
    unlike $e, qr/sk-SECRET/, '... without whatever looked like a key';
    ok $Store->save_provider(provider => 'stub', remove_key => '1')->{ok}, 'the stub provider is restored';
    ok $Store->save_chat_catalog({ provider => 'stub', base => '',
        models => [ { id => 'stub-chat', name => 'Stub Chat' } ] })->{ok}, '... with its chat model';
}
{
    local $Amin::AI::Chat::Run::DISPATCH = sub { die "no route\n" };
    like(Amin::AI::Chat::Run->send(text => 'go', model => 'stub-chat')->{err}, qr/no route/, 'a dispatch failure is reported, not thrown');
}

# ── the roster: named agents ──
{
    ok $Store->save_agent(name => 'Reviewer', model => 'stub-chat', role => 'You review diffs.')->{ok}, 'an agent saves';
    is $Store->agent('Reviewer')->{model}, 'stub-chat', '... and reads back';
    like $Store->save_agent(name => '')->{err}, qr/name/, 'an agent needs a name';
    like $Store->save_agent(name => 'a/b')->{err}, qr/letters, digits/, 'agent names are constrained';
    like $Store->save_agent(name => 'Long', role => 'x' x 1001)->{err}, qr/1000 bytes/, 'a role is bounded';
    ok $Store->save_agent(name => 'Reviewer', model => 'stub-chat', role => 'New role.')->{ok}, 'saving the same name edits';
    is $Store->agent('Reviewer')->{role}, 'New role.', '... the agent in place';
    is scalar @{ $Store->roster }, 1, 'the roster has one agent';

    my $t;
    {
        local $Amin::AI::Chat::Run::DISPATCH = fake_reply('k');
        $t = Amin::AI::Chat::Run->send(text => 'hi', agent => 'Reviewer');
    }
    like $seen_xml, qr{<ai:system>New role\.\s*You can call the workspace tools},
        'an agent supplies the system voice, with the tools guide after it';
    is $t->{agent}, 'Reviewer', 'the result names the agent';

    ok $Store->delete_agent('Reviewer')->{ok}, 'an agent is removed';
    is scalar @{ $Store->roster }, 0, '... and leaves the roster';
    like $Store->delete_agent('Reviewer')->{err}, qr/Unknown agent/, 'removing twice is refused';
}

# ── approvals: what the workspace is waiting on ──
{
    my $a = $Store->add_approval(tool => 'write', target => 'lib/App.pm', summary => "**write** lib/App.pm\n+ one line");
    ok $a->{ok}, 'an approval is asked';
    my $id = $a->{id};
    is scalar @{ $Store->approvals('pending') }, 1, '... and is pending';
    is $Store->approval($id)->{tool}, 'write', '... lookable by id';
    like $Store->resolve_approval($id, 'maybe')->{err}, qr/Approve or deny/, 'the answer is binary';
    ok $Store->resolve_approval($id, 'approved')->{ok}, 'an approval is answered';
    is scalar @{ $Store->approvals('pending') }, 0, '... and leaves the pending list';
    is $Store->approval($id)->{state}, 'approved', '... recording the decision';
    like $Store->add_approval(tool => 'a/b')->{err}, qr/Which tool/, 'a tool name is constrained';
}

# ── surface: the rail ──
{
    my $cur = $Store->current_id;
    my $rail = run('Amin::AI::Chat::Rail', 'rail', session => $cur, csrf => 'tok');
    my @ids = map { $_->[2]{id} // '' } $rail->starts('section');
    is_deeply \@ids, [qw(project sessions)], 'the rail is the project card and the session list';
    my @actions = map { $_->[2]{value} } grep { ($_->[2]{name} // '') eq 'axa.action' } $rail->starts('field');
    is_deeply \@actions, [qw(session.new project.save)], 'the rail offers a new chat and a project';
    my @open = grep { ($_->[2]{value} // '') eq $cur } $rail->starts('field');
    ok @open, 'the open session is a GET target';
    like $rail->all, qr/open/, '... and is marked open';
}
{
    my $t = run('Amin::AI::Chat::Transcript', 'transcript', session => $Store->current_id);
    my ($sec) = $t->starts('section');
    is $sec->[2]{id}, 'transcript', 'the transcript is the conversation';
    ok scalar($t->starts('card')) >= 2, 'every turn is a card';
    like $t->all, qr/you/, 'a user turn is badged';
    like $t->all, qr/hello world/, 'an assistant turn is shown';
    ok scalar($t->starts('markdown')) >= 1, '... as markdown';
    my $empty = run('Amin::AI::Chat::Transcript', 'transcript', session => '');
    like $empty->all, qr/Start a chat/, 'no session says how to begin';
}
{
    $Store->save_agent(name => 'Reviewer', model => 'stub-chat', role => 'Review.');
    my $pr = run('Amin::AI::Chat::Prompt', 'prompt', csrf => 'tok', session => 'S1', model => 'stub-chat');
    my %f = map { ($_->[2]{name} // '') => $_->[2] } $pr->starts('field');
    is $f{'axa.csrf'}{value}, 'tok', 'the prompt carries the csrf';
    is $f{'axa.action'}{value}, 'chat.send', '... and posts chat.send';
    is $f{'axa.param.session'}{value}, 'S1', '... with the open session';
    is $f{'axa.param.text'}{type}, 'multiline', 'the message is multi-line';
    is_deeply [ map { $_->[2]{name} } $pr->starts('select') ],
        [ 'axa.param.agent', 'axa.param.model' ], 'agent and model are pickers';
    my ($sel) = grep { ($_->[2]{selected} // '') eq '1' && ($_->[2]{value} // '') eq 'stub-chat' } $pr->starts('option');
    ok $sel, 'the chosen model is selected';

    $Store->drop_catalog;
    my $none = run('Amin::AI::Chat::Prompt', 'prompt', csrf => 'tok');
    like $none->all, qr/No chat models discovered/, 'without discovery the composer says why';
    $Store->save_chat_catalog({ provider => 'stub', base => '',
        models => [ { id => 'stub-chat', name => 'Stub Chat' } ] });
}
{
    my $team = run('Amin::AI::Chat::Team', 'team', csrf => 'tok');
    my ($sec) = $team->starts('section');
    is $sec->[2]{id}, 'team', 'the roster is a section';
    like $team->all, qr/Reviewer/, 'an agent is shown';
    my @acts = map { $_->[2]{value} } grep { ($_->[2]{name} // '') eq 'axa.action' } $team->starts('field');
    is_deeply \@acts, [ 'team.delete', 'team.save' ], 'the team is edited by effect forms';
}
{
    my $ap = $Store->add_approval(tool => 'write', target => 'lib/App.pm', summary => 'one line') or die;
    my $act = run('Amin::AI::Chat::Activity', 'activity', csrf => 'tok');
    my ($sec) = $act->starts('section');
    is $sec->[2]{id}, 'activity', 'approvals are a section';
    my ($gate) = $act->starts('gate');
    is $gate->[2]{state}, 'pending', 'a gate is pending';
    is $gate->[2]{kind}, 'write', '... and names its tool';
    is $gate->[2]{title}, 'lib/App.pm', '... and its target';
    my @dec = map { $_->[2]{value} } grep { ($_->[2]{name} // '') eq 'axa.param.decision' } $act->starts('field');
    is_deeply \@dec, [ 'approved', 'denied' ], 'both answers are offered';
    $Store->resolve_approval($ap->{id}, 'denied');
    my $clear = run('Amin::AI::Chat::Activity', 'activity', csrf => 'tok');
    like $clear->all, qr/Nothing is waiting/, 'a resolved gate leaves the list';
}
{
    $Store->save_catalog({ provider => 'stub', base => '',
        models => [ { id => 'tune-1', name => 'Tune One' } ] });
    my $h = run('Amin::AI::Music::Header', 'header', tab => 'chat', csrf => 'tok');
    like $h->all, qr/workspace/, 'the workspace header names the product';
    my %nav = map { ($_->[2]{title} // '') => $_->[2]{to} } $h->starts('navigate');
    is $nav{chats}, '/', 'the header links to the chats tab';
    is $nav{music}, '/?tab=music', '... and the music tab';
    like $h->all, qr/stub-chat/, '... and reports the selected chat model';
    my $mh = run('Amin::AI::Music::Header', 'header', tab => 'music', csrf => 'tok');
    like $mh->all, qr/1 model/, 'the music tab reports the music catalog';
    {
        local $ENV{AMIN_APP_PROFILE} = 'music';
        my $solo = run('Amin::AI::Music::Header', 'header', csrf => 'tok');
        like $solo->all, qr/music/, 'a music host paints the bench';
        unlike $solo->all, qr/chats/, '... with no tab switch';
    }
}

# ── the live turn paints into the lane ──
{
    local $Amin::AI::Chat::Run::DISPATCH = fake_reply('a **reply** that streams in one go');
    my $ch = run('Amin::AI::Chat::Chat', 'chat', text => 'ping', model => 'stub-chat',
        session => $Store->current_id, csrf => 'tok');
    my @swaps = map { $_->[2]{for} . ':' . $_->[2]{mode} } $ch->starts('swap');
    is_deeply \@swaps, [ 'activity-lane:append', 'live-text:md-append', 'live-status:text', 'live-card:replace' ],
        'the user turn and a waiting card, then streamed markdown, then the finished reply';
    like $ch->all, qr/ping/, 'the user message is painted first';
    like $ch->all, qr/a \*\*reply\*\*/, 'the reply is painted as it arrives and finished';
}
{
    local $Amin::AI::Chat::Run::DISPATCH = sub { die "no route\n" };
    my $ch = run('Amin::AI::Chat::Chat', 'chat', text => 'ping', model => 'stub-chat', csrf => 'tok');
    like $ch->all, qr/no route/, 'a failed turn says why inside its card';
    like $ch->all, qr/was kept/, '... and reassures the message is kept';
}

# ── tools: the turn becomes a loop confined to the workspace ────────────
require Amin::Machine::Dispatcher;
our $wire;
sub real_dispatch {
    my ($mode, $xml, $h) = @_;
    $wire = $xml;
    Amin::Machine::Dispatcher->run(
        mode => $mode, source_xml => $xml, Handler => $h,
        late_filters_enable => { map => 0, ui => 0 },
    );
}

sub workspace {
    my $ws = tempdir(CLEANUP => 1);
    make_path("$ws/lib");
    open my $fh, '>:raw', "$ws/notes.txt" or die $!;
    print {$fh} "alpha\nbeta\n";
    close $fh;
    return $ws;
}

# The project is a declaration in the store, explicit and absolute.
sub open_project {
    my $r = $Store->set_project($_[0]);
    die "could not open the project: $r->{err}" if $r->{err};
    return $r;
}
sub close_project { $Store->set_project('') }

# Each chat's scratch folder lives in the system temp dir; the test owns
# everything it creates, so take it back when the run ends.
END {
    require File::Path;
    my $list = eval { $Store->sessions(1000) } // [];
    for my $s (@$list) {
        my $d = Amin::AI::App::Workspace->scratch($s->{id});
        File::Path::rmtree($d) if -d $d;
    }
}

{
    my $ws  = workspace();
    my $sid = $Store->new_session->{session};
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Let me read that.',
          calls => [ { name => 'read', args => { path => 'notes.txt' } } ] },
        { text  => 'It says alpha and beta.' },
    ];

    my $r = Amin::AI::Chat::Run->send(text => 'read notes', model => 'stub-chat', session => $sid);
    ok $r->{ok}, 'a tool turn completes';
    is $r->{text}, 'It says alpha and beta.', '... with the second round as the answer';
    is scalar @{ $r->{notes} }, 1, 'the call is noted';
    is $r->{notes}[0]{name}, 'read', '... by name';
    ok $r->{notes}[0]{ok}, '... successfully';
    like $r->{notes}[0]{text}, qr/alpha/, '... with what it read';

    like $wire, qr/<ai:tools>/, 'the model was offered tools';
    like $wire, qr/<ai:tool name="read"/, '... including read';
    like $wire, qr/<ai:message role="assistant">/,
        'the call turn replays as the assistant';
    like $wire, qr/<ai:call id="stub-call-\d+" name="read">/,
        '... carrying the call it made';
    like $wire, qr/<ai:message role="tool" call="stub-call-\d+">/,
        '... and the result answers it';

    my $s = $Store->session($sid);
    is $s->{messages}[-1]{text}, 'It says alpha and beta.', 'the answer is recorded';
    my ($tool) = grep { ($_->{role} // '') eq 'tool' } @{ $s->{messages} };
    ok $tool, 'the tool turn is in the transcript';
    is $tool->{name}, 'read', '... named';
    like $tool->{text}, qr/alpha/, '... with the output';
    my ($acall) = grep { $_->{calls} } @{ $s->{messages} };
    is $acall->{calls}[0]{name}, 'read', '... and the assistant turn keeps its call';
}

# ── reasoning: the model's working notes stream before the answer ──────
{
    my $sid = $Store->new_session->{session};
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { reasoning => 'Checking the notes first', text => 'They say alpha.' },
    ];
    my @think;
    my $r = Amin::AI::Chat::Run->send(text => 'notes?', model => 'stub-chat', session => $sid,
        on_reasoning => sub { push @think, $_[0] });
    ok $r->{ok}, 'a thinking turn completes';
    ok scalar(@think), 'reasoning streams to the caller';
    is $r->{reasoning}, 'Checking the notes first', 'the turn reports its reasoning';
    is $r->{text}, 'They say alpha.', '... and its answer';
    unlike $r->{text}, qr/Checking the notes/, '... which stays out of the reply';
}

{
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { reasoning => 'Weighing **ping**', text => 'pong' },
    ];
    my $ch = run('Amin::AI::Chat::Chat', 'chat', text => 'ping', model => 'stub-chat',
        session => $Store->current_id, csrf => 'tok');
    my @swaps = map { $_->[2]{for} . ':' . $_->[2]{mode} } $ch->starts('swap');
    ok scalar(grep { $_ eq 'live-thoughts:md-append' } @swaps),
        'reasoning paints into its own leaf while the turn runs';
    ok scalar($ch->starts('thought')), 'the finished card keeps a thoughts block';
    like $ch->all, qr/Weighing \*\*ping\*\*/, '... holding what the model thought';
    like $ch->all, qr/pong/, '... above the answer';
}

# ── the right pane: the project's files ────────────────────────────────
{
    my $ws = workspace();
    open_project($ws);

    my $files = run('Amin::AI::Chat::Files', 'files', session => 'S1');
    my ($sec) = $files->starts('section');
    is $sec->[2]{id}, 'files', 'the document view is a section';
    like $files->all, qr/notes\.txt/, 'the top level lists a file';
    like $files->all, qr/lib/, '... and a directory';
    unlike $files->all, qr/A path is required/, '... without asking for a path';
    like $files->all, qr/◆/, '... headed by the project badge';
    (my $pjname = Cwd::realpath($ws)) =~ s{\A.*/}{};
    like $files->all, qr/\Q$pjname\E/, '... and its name';

    my $doc = run('Amin::AI::Chat::Files', 'files', session => 'S1', file => 'notes.txt');
    like $doc->all, qr/alpha/, 'opening a file shows its text';

    my $bad = run('Amin::AI::Chat::Files', 'files', session => 'S1', file => '../secret');
    unlike $bad->all, qr/beta/, 'a path outside the workspace reads nothing';

    close_project();
    my $sid = $Store->new_session->{session};
    my $scratch = run('Amin::AI::Chat::Files', 'files', session => $sid);
    like $scratch->all, qr/Scratch/, 'with no project the pane names the scratch folder';
    like $scratch->all, qr/\Qamin-ai-\E/, '... and where it lives';
    unlike $scratch->all, qr/notes\.txt/, '... which is not the project';
    open_project($ws);
}

# ── a declared project that vanished refuses tools, not the chat ───────
{
    my $gone = tempdir(CLEANUP => 1);
    open_project($gone);
    rmdir $gone;
    my $sid = $Store->new_session->{session};
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [ { text => 'hi' } ];
    my $r = Amin::AI::Chat::Run->send(text => 'ping', model => 'stub-chat', session => $sid);
    like $r->{err}, qr/is missing/, 'a missing project stops the turn';
    my $rail = run('Amin::AI::Chat::Rail', 'rail', session => $sid, csrf => 'tok');
    like $rail->all, qr/folder is missing/, '... and the rail says why';
    close_project();
}

# ── the rail leads with the project, then the chats ────────────────────
{
    my $ws = workspace();
    open_project($ws);
    my $rail = run('Amin::AI::Chat::Rail', 'rail', session => '', csrf => 'tok');
    my @ids = map { $_->[2]{id} // '' } $rail->starts('section');
    is_deeply \@ids, [qw(project sessions)], 'the project card sits above the chat list';
    like $rail->all, qr/1 file · 1 dirs?/, '... counting what the tools can reach';
    like $rail->all, qr/close project/, '... and a way to close it';
    like $rail->all, qr/Open project/, '... beside the form that declares one';

    close_project();
    my $scr = run('Amin::AI::Chat::Rail', 'rail', session => '', csrf => 'tok');
    like $scr->all, qr/Scratch/, 'with no project the rail names the scratch workspace';
    like $scr->all, qr/own folder until you open a project/, '... and explains the fallback';
    open_project($ws);
}

# ── the transcript folds tool rounds into context, not bubbles ─────────
{
    my $ws  = workspace();
    my $sid = $Store->new_session->{session};
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { reasoning => 'Reading first', text => 'Checking.',
          calls => [ { name => 'read', args => { path => 'notes.txt' } } ] },
        { text => 'It says alpha.' },
    ];
    my $r = Amin::AI::Chat::Run->send(text => 'read', model => 'stub-chat', session => $sid);
    ok $r->{ok}, 'a tool turn that thinks completes';
    is $r->{reasoning}, 'Reading first', 'reasoning from the tool round is reported';

    my $t = run('Amin::AI::Chat::Transcript', 'transcript', session => $sid);
    like $t->all, qr/called read/, 'the call round names its tool';
    like $t->all, qr/alpha/, 'the tool output is shown as context';
    like $t->all, qr/It says alpha/, '... under the answer';
}

{
    my $ws  = workspace();
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Reading.',
          calls => [ { name => 'read', args => { path => '../outside.txt' } } ] },
        { text  => 'That path is outside.' },
    ];
    my $r = Amin::AI::Chat::Run->send(text => 'peek', model => 'stub-chat');
    ok $r->{ok}, 'a refused call does not sink the turn';
    is $r->{notes}[0]{ok}, 0, '... the note records the refusal';
    like $r->{notes}[0]{text}, qr/escapes/, '... saying why';
}

{
    my $ws  = workspace();
    my $sid = $Store->new_session->{session};
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Writing it.',
          calls => [ { name => 'write',
                       args => { path => 'out.txt', content => "made\n" } } ] },
        { text  => 'Wrote it.' },
    ];

    my $r = Amin::AI::Chat::Run->send(text => 'write it', model => 'stub-chat', session => $sid);
    ok $r->{ok} && $r->{waiting}, 'a write stops the loop to ask';
    is scalar @{ $r->{pending} }, 1, '... at one gate';
    is $r->{pending}[0]{name}, 'write', '... for the write';
    is $r->{pending}[0]{target}, 'out.txt', '... on its path';
    my $id = $r->{pending}[0]{approval};
    my $ap = $Store->approval($id);
    is $ap->{session}, $sid, 'the gate remembers its session';
    is $ap->{call}, $r->{pending}[0]{call}, '... and the call it answers';
    like $ap->{args}, qr/"out\.txt"/, '... and the arguments';
    is $ap->{root}, Cwd::realpath($ws), '... and the jail it was asked in';
    ok !-e "$ws/out.txt", 'nothing was written before the answer';

    my $rec = run('Amin::AI::Chat::ApprovalResolve', 'approval-resolve',
        id => $id, decision => 'approved');
    my ($res) = $rec->starts('result');
    is $res->[2]{ok}, 1, 'approving reports ok';
    like $res->[2]{notice}, qr/continue/, '... and says how to resume';
    is slurp("$ws/out.txt"), "made\n", 'approval is the moment the write happens';
    my ($tool) = grep { ($_->{role} // '') eq 'tool' } @{ $Store->session($sid)->{messages} };
    like $tool->{text}, qr/Wrote out\.txt/, '... recorded as the tool turn';

    my $next = Amin::AI::Chat::Run->send(text => 'continue', model => 'stub-chat', session => $sid);
    ok $next->{ok}, 'the model picks the result up';
    is $next->{text}, 'Wrote it.', '... and finishes';
    like $wire, qr/<ai:message role="tool" call="stub-call-\d+">\s*Wrote out\.txt/,
        'the executed result is on the wire in the next round';
}

{
    my $ws  = workspace();
    my $sid = $Store->new_session->{session};
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Writing it.',
          calls => [ { name => 'write',
                       args => { path => 'no.txt', content => 'x' } } ] },
    ];
    my $r = Amin::AI::Chat::Run->send(text => 'write', model => 'stub-chat', session => $sid);
    ok $r->{waiting}, 'a second write waits';
    my $rec = run('Amin::AI::Chat::ApprovalResolve', 'approval-resolve',
        id => $r->{pending}[0]{approval}, decision => 'denied');
    my ($res) = $rec->starts('result');
    is $res->[2]{ok}, 1, 'denying reports ok';
    unlike $res->[2]{notice}, qr/continue/, '... and offers no resume';
    ok !-e "$ws/no.txt", 'the file was not written';
    my ($tool) = grep { ($_->{role} // '') eq 'tool' } @{ $Store->session($sid)->{messages} };
    like $tool->{text}, qr/Denied by the user/, 'the transcript says why nothing happened';
}

{
    close_project();
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT =
        [ map { { text => "round $_", calls => [ { name => 'list', args => { path => '.' } } ] } }
          1 .. 8 ];
    my $r = Amin::AI::Chat::Run->send(text => 'loop forever', model => 'stub-chat');
    like $r->{err}, qr/kept calling tools/, 'the round cap ends a tool loop';
}

{
    my $ws  = workspace();
    my $sid = $Store->new_session->{session};
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Reading and writing.',
          calls => [
              { name => 'read',  args => { path => 'notes.txt' } },
              { name => 'write', args => { path => 'out.txt', content => 'x' } },
          ] },
    ];
    my $ch = run('Amin::AI::Chat::Chat', 'chat', text => 'go', model => 'stub-chat',
        session => $sid, csrf => 'tok');
    my ($out) = $ch->starts('output');
    ok $out, 'a tool result is painted';
    like $ch->all, qr/alpha/, '... with the output';
    like $ch->all, qr/\bread\b/, '... under its tool badge';
    my ($gate) = $ch->starts('gate');
    ok $gate, 'a gated call paints a gate';
    is $gate->[2]{state}, 'pending', '... waiting';
    is $gate->[2]{kind}, 'write', '... naming the tool';
    like $gate->[2]{title}, qr/out\.txt/, '... and its target';
    like $ch->all, qr/Approvals panel/, '... and where to answer';
}

{
    my $ws = workspace();
    open_project($ws);
    my $pr = run('Amin::AI::Chat::Prompt', 'prompt', csrf => 'tok', session => 'S1');
    like $pr->all, qr/tools on/, 'the composer says the tools are on';
    like $pr->all, qr/tools on · project \S+/, '... naming the project';

    close_project();
    my $scr = run('Amin::AI::Chat::Prompt', 'prompt', csrf => 'tok', session => 'S1');
    like $scr->all, qr/tools on · scratch folder/, '... or the scratch folder';
    open_project($ws);
}

{
    my $ws  = workspace();
    open_project($ws);
    local $Amin::AI::Chat::Run::DISPATCH = \&real_dispatch;
    local $Amin::AI::Provider::Stub::SCRIPT = [
        { text  => 'Running it.',
          calls => [ { name => 'exec', args => { argv => ['echo', 'hi'] } } ] },
    ];
    my $r = Amin::AI::Chat::Run->send(text => 'run it', model => 'stub-chat');
    ok $r->{waiting}, 'exec waits for the user too';
    local $Amin::AI::Tools::EXEC_RUN = sub {
        return { ok => 0, text => 'The sandbox refused to run the command: no ABI' };
    };
    my $rec = run('Amin::AI::Chat::ApprovalResolve', 'approval-resolve',
        id => $r->{pending}[0]{approval}, decision => 'approved');
    my ($res) = $rec->starts('result');
    is $res->[2]{ok}, 1, 'approval records the attempt';
    my ($tool) = grep { ($_->{name} // '') eq 'exec' }
        @{ $Store->session($r->{session})->{messages} };
    ok $tool, 'the exec attempt is in the transcript';
    like $tool->{text}, qr/sandbox refused/, '... carrying the refusal';
}

# ── effects report through the shared result ──
{
    my $s = run('Amin::AI::Chat::SessionNew', 'session-new');
    my ($res) = $s->starts('result');
    is $res->[2]{ok}, 1, 'starting a chat reports ok';
    like $res->[2]{session}, qr{\A\d{8}-\d{6}-[0-9a-f]+\z}, '... and hands the new id back';
    my $t = run('Amin::AI::Chat::TeamSave', 'team-save', name => 'Writer', model => 'chat-1', role => 'Write.');
    my ($ts) = $t->starts('result');
    is $ts->[2]{ok}, 1, 'saving an agent reports ok';
    my $d = run('Amin::AI::Chat::TeamDelete', 'team-delete', name => 'Writer');
    my ($td) = $d->starts('result');
    is $td->[2]{ok}, 1, 'deleting an agent reports ok';

    my $pj = run('Amin::AI::Chat::ProjectSave', 'project-save', path => workspace());
    my ($ps) = $pj->starts('result');
    is $ps->[2]{ok}, 1, 'declaring a project reports ok';
    my $no = run('Amin::AI::Chat::ProjectSave', 'project-save', path => 'relative/dir');
    my ($ns) = $no->starts('result');
    is $ns->[2]{ok}, 0, 'a relative path is refused';
    like $ns->[2]{err}, qr/absolute/, '... with a reason';
    my $cl = run('Amin::AI::Chat::ProjectSave', 'project-save', path => '');
    my ($cs) = $cl->starts('result');
    is $cs->[2]{ok}, 1, 'an empty path closes the project';
}

# ── Page: the workspace surface ──
{
    my $rec = Rec->new; my $pg = Amin::AI::App::Page->new(Handler => $rec);
    $pg->start_element(ev($MU, 'request', csrf => 'tok'));
    $pg->end_element(ev($MU, 'request'));
    my %app = map { ($_->[1] => $_->[2]) } $rec->starts('rail'), $rec->starts('prompt'),
        $rec->starts('team'), $rec->starts('files');
    ok exists $app{rail} && exists $app{prompt} && exists $app{team},
        'the workspace paints the chat surface';
    ok exists $app{files}, '... the document view on the right';
    is scalar($rec->starts('column')), 3, '... in three panes: rail, conversation, documents';
    ok !scalar($rec->starts('composer')), '... and not the music bench';
    my ($hd) = $rec->starts('header');
    is $hd->[2]{tab}, 'chat', 'the chat tab is the default';
    my ($tr) = $rec->starts('transcript');
    is $tr->[2]{session}, $Store->current_id, 'the open chat is rendered';
    my ($app_el) = $rec->starts('app');
    is $app_el->[2]{title}, 'ai', 'the page is the ai product';
    is $app_el->[2]{theme}, 'soft-studio', '... on the soft-studio theme';
}
{
    my $rec = Rec->new; my $pg = Amin::AI::App::Page->new(Handler => $rec);
    $pg->start_element(ev($MU, 'request', tab => 'music', csrf => 'tok'));
    $pg->end_element(ev($MU, 'request'));
    ok scalar($rec->starts('composer')), 'the music tab paints the bench from the same page';
    ok !scalar($rec->starts('rail')), '... and no chat rail';
    my ($hm) = $rec->starts('header');
    is $hm->[2]{tab}, 'music', 'the header follows the tab';
}
{
    my $rec = Rec->new; my $pg = Amin::AI::App::Page->new(Handler => $rec);
    $pg->start_element(ev($MU, 'action', op => 'chat.send', text => 'go', model => 'stub-chat',
        session => $Store->current_id, csrf => 'tok'));
    $pg->end_element(ev($MU, 'action'));
    my ($ch) = $rec->starts('chat');
    is $ch->[2]{text}, 'go', 'a chat action places the live turn';
    is $ch->[2]{session}, $Store->current_id, '... in the open session';
    my ($pp) = $rec->starts('prompt');
    is $pp->[2]{model}, 'stub-chat', '... with the model the composer chose';
}
{
    my $sid = $Store->current_id;
    my $rec = Rec->new; my $pg = Amin::AI::App::Page->new(Handler => $rec);
    $pg->start_element(ev($MU, 'result', ok => 1, notice => 'Started a new chat.', session => 'S-NEW'));
    $pg->end_element(ev($MU, 'result'));
    $pg->start_element(ev($MU, 'request', csrf => 'tok'));
    $pg->end_element(ev($MU, 'request'));
    like $rec->all, qr/Started a new chat/, 'the notice is shown';
    my ($tn) = $rec->starts('transcript');
    is $tn->[2]{session}, 'S-NEW', 'a new session id opens that chat';
    $Store->select_session($sid);
}
{
    my $rec = Rec->new; my $pg = Amin::AI::App::Page->new(Handler => $rec);
    $pg->start_element(ev($MU, 'action', op => 'nope', csrf => 'tok'));
    $pg->end_element(ev($MU, 'action'));
    like $rec->all, qr/Unknown action/, 'an unknown action is reported';
}

# ── the action table is profile-gated ──
{
    require Amin::AXA::App;
    my $dir = "$FindBin::Bin/..";
    my $ai = Amin::AXA::App->load($dir, profile => 'ai');
    for my $a (qw(chat.send session.new project.save team.save team.delete
                  approval.resolve music.make settings.save)) {
        ok $ai->action_named($a), "the ai host knows $a";
    }
    my $music = Amin::AXA::App->load($dir, profile => 'music');
    for my $a (qw(chat.send session.new team.save team.delete approval.resolve)) {
        ok !$music->action_named($a), "a music host has no $a";
    }
    ok $music->action_named('music.make'), '... but keeps the bench actions';
    ok $music->action_named('settings.save'), '... and the shared settings';
    ok $music->get_route('/settings'), 'the settings route is shared too';
}

done_testing;
