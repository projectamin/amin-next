#!/usr/bin/env perl
# t/82-ai-tools.t — the workspace tools a chat model may call.
#
# Every tool is confined to AMIN_AI_WORKSPACE: paths are relative, `..` and
# absolute paths never resolve, and a symlink inside the workspace cannot
# point a read or write outside it.  Writes and patches are bounded and
# atomic; exec builds a sandbox profile and runs it through the machine (no
# host shell), so where the kernel ABI is missing it fails closed.
use v5.38; use warnings; use utf8;
use Test2::V0;
no warnings 'once';
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../perl-lib';

require Amin::AI::Tools;

my $WS = tempdir(CLEANUP => 1);
make_path("$WS/lib");
open my $fh, '>:raw', "$WS/notes.txt" or die $!;
print {$fh} "alpha\nbeta\nGamma\n";
close $fh;
open $fh, '>:raw', "$WS/lib/App.pm" or die $!;
print {$fh} "package App;\nmy \$one = ONE;\nmy \$two = ONE;\n";
close $fh;
make_path("$WS/.git");
open $fh, '>:raw', "$WS/.git/HEAD" or die $!;
print {$fh} "ref: refs/heads/main\n";
close $fh;

my $OUTSIDE = tempdir(CLEANUP => 1);
open $fh, '>:raw', "$OUTSIDE/secret.txt" or die $!;
print {$fh} "do not read me\n";
close $fh;
my $LINK = "$WS/escape";
my $have_link = eval { symlink($OUTSIDE, $LINK); -l $LINK } // 0;

sub slurp { open my $h, '<:raw', shift or return ''; local $/; my $s = <$h>; $s // '' }

# ── without a root there are no tools at all ────────────────────────────
{
    local $ENV{AMIN_AI_WORKSPACE} = '';
    is Amin::AI::Tools->enabled, 0, 'no workspace root, no tools';
    my $r = Amin::AI::Tools->run(name => 'list', args => {});
    is $r->{ok}, 0, 'list refuses without a root';
    like $r->{text}, qr/not configured/, '... and says why';
    is Amin::AI::Tools->root, '', 'the root is empty';
}

{
    local $ENV{AMIN_AI_WORKSPACE} = '/nonexistent/not/a/dir';
    is Amin::AI::Tools->enabled, 0, 'a root that is not a directory is not enabled';
}

local $ENV{AMIN_AI_WORKSPACE} = $WS;

# ── the declarations the model sees ─────────────────────────────────────
{
    is Amin::AI::Tools->enabled, 1, 'a real root enables the tools';
    is([ Amin::AI::Tools->names ],
        [qw(list read search write patch exec)], 'the tool set');
    for my $t (qw(write patch exec)) {
        ok Amin::AI::Tools->needs_approval($t), "$t waits for the user";
    }
    for my $t (qw(list read search)) {
        ok !Amin::AI::Tools->needs_approval($t), "$t runs inline";
    }
    my ($read) = grep { $_->{name} eq 'read' } @{ Amin::AI::Tools->declarations };
    is $read->{parameters}{required}[0], 'path', 'read requires a path';
    is $read->{parameters}{properties}{path}{type}, 'string', '... a string';
    like Amin::AI::Tools->run(name => 'nope', args => {})->{text},
        qr/Unknown tool/, 'an unknown tool is refused';
    like Amin::AI::Tools->run(name => 'read; rm', args => {})->{text},
        qr/Unknown tool/, 'a tool name cannot smuggle a command';
}

# ── confinement ─────────────────────────────────────────────────────────
{
    my @bad = (
        ['/etc/passwd',      qr/Absolute/],
        ['../outside',       qr/escapes/],
        ['lib/../../up',     qr/escapes/],
        ["notes.txt\0.txt",  qr/NUL/],
        ['',                 qr/required/],
    );
    for my $c (@bad) {
        my $r = Amin::AI::Tools->run(name => 'read', args => { path => $c->[0] });
        is $r->{ok}, 0, "read refuses '$c->[0]'";
        like $r->{text}, $c->[1], '... with a reason';
    }
    my ($path, $err) = Amin::AI::Tools->_resolve('.');
    ok !$err, 'the root itself resolves';
    is $path, Amin::AI::Tools->_root_real, '... to the real root';
}

{
    $have_link or skip 'symlinks unavailable on this host', 3;
    my ($path, $err) = Amin::AI::Tools->_resolve('escape/secret.txt');
    ok $err, 'a symlink cannot point outside the workspace';
    like $err, qr/escapes/, '... and says so';
    my $r = Amin::AI::Tools->run(name => 'read', args => { path => 'escape/secret.txt' });
    is $r->{ok}, 0, '... so the read is refused';
}

# ── list ────────────────────────────────────────────────────────────────
{
    my $r = Amin::AI::Tools->run(name => 'list', args => {});
    is $r->{ok}, 1, 'the root lists';
    like $r->{text}, qr/\Aworkspace root:/, '... under a root heading';
    like $r->{text}, qr/notes\.txt \(\d+ B\)/, '... a file with its size';
    like $r->{text}, qr{^lib/$}m, '... a directory with a slash';
    unlike $r->{text}, qr/App\.pm/, 'depth 1 stops at the directory';
    like $r->{text}, qr{^\.git/$}m, 'dot dirs are listed like any other';

    my $deep = Amin::AI::Tools->run(name => 'list', args => { path => 'lib', depth => 2 });
    like $deep->{text}, qr{^lib/App\.pm \(}m, 'depth 2 descends';
    like $deep->{text}, qr/\Alib:/, '... heading the named directory';

    like Amin::AI::Tools->run(name => 'list', args => { path => 'notes.txt' })->{text},
        qr/Not a directory/, 'a file is not a directory';
}

# ── read ────────────────────────────────────────────────────────────────
{
    my $r = Amin::AI::Tools->run(name => 'read', args => { path => 'notes.txt' });
    is $r->{ok}, 1, 'a file reads';
    is $r->{count}, 3, '... all its lines';
    like $r->{text}, qr/^\s+1\s+alpha$/m, '... numbered from one';
    like $r->{text}, qr/^\s+3\s+Gamma$/m, '... to the last';

    my $mid = Amin::AI::Tools->run(name => 'read',
        args => { path => 'notes.txt', offset => 2, limit => 1 });
    is $mid->{count}, 1, 'offset and limit select a window';
    like $mid->{text}, qr/^\s+2\s+beta$/m, '... the right line';
    like $mid->{text}, qr/1 more lines; read with offset=3/, '... and say what is left';

    like Amin::AI::Tools->run(name => 'read',
        args => { path => 'notes.txt', offset => 99 })->{text},
        qr/past the end/, 'an offset past the end says so';
    like Amin::AI::Tools->run(name => 'read', args => { path => 'lib' })->{text},
        qr/Not a file/, 'a directory is not a file';
}

# ── search ──────────────────────────────────────────────────────────────
{
    my $r = Amin::AI::Tools->run(name => 'search', args => { pattern => 'beta' });
    is $r->{ok}, 1, 'a pattern searches';
    like $r->{text}, qr{^notes\.txt:2: beta$}m, '... finding path, line and text';

    my $pm = Amin::AI::Tools->run(name => 'search',
        args => { pattern => 'ONE', glob => '.pm' });
    like $pm->{text}, qr{^lib/App\.pm:2: }, 'a glob narrows the walk';
    unlike $pm->{text}, qr/notes\.txt/, '... and excludes the rest';

    like Amin::AI::Tools->run(name => 'search', args => { pattern => 'refs' })->{text},
        qr/No matches/, '.git is not searched';
    like Amin::AI::Tools->run(name => 'search', args => { pattern => '(' })->{text},
        qr/valid regular expression/, 'an invalid pattern is refused';
    like Amin::AI::Tools->run(name => 'search', args => {})->{text},
        qr/pattern is required/, 'a pattern is required';
}

# ── write and patch ─────────────────────────────────────────────────────
{
    my $w = Amin::AI::Tools->run(name => 'write',
        args => { path => 'deep/er/new.txt', content => "hello\nworld\n" });
    is $w->{ok}, 1, 'a write creates parents and the file';
    is $w->{path}, 'deep/er/new.txt', '... reporting the relative path';
    is slurp("$WS/deep/er/new.txt"), "hello\nworld\n", '... with the exact bytes';
    like Amin::AI::Tools->run(name => 'write',
        args => { path => '../x.txt', content => 'x' })->{text},
        qr/escapes/, 'a write cannot escape the workspace';
    like Amin::AI::Tools->run(name => 'write', args => { path => 'x.txt' })->{text},
        qr/Content is required/, 'a write needs content (even empty)';
    ok Amin::AI::Tools->run(name => 'write',
        args => { path => 'empty.txt', content => '' })->{ok}, 'an empty file is a write';

    my $p = Amin::AI::Tools->run(name => 'patch',
        args => { path => 'notes.txt', old => 'beta', new => 'BETA' });
    is $p->{ok}, 1, 'a unique snippet patches';
    is $p->{line}, 2, '... reporting the line it changed';
    is slurp("$WS/notes.txt"), "alpha\nBETA\nGamma\n", '... the file in place';

    ok Amin::AI::Tools->run(name => 'patch',
        args => { path => 'notes.txt', old => 'BETA', new => '' })->{ok},
        'an empty replacement deletes the snippet';
    is slurp("$WS/notes.txt"), "alpha\n\nGamma\n", '... leaving the line empty';

    like Amin::AI::Tools->run(name => 'patch',
        args => { path => 'lib/App.pm', old => 'ONE', new => 'TWO' })->{text},
        qr/occurs 2 times/, 'an ambiguous snippet is refused';
    like Amin::AI::Tools->run(name => 'patch',
        args => { path => 'lib/App.pm', old => 'NOPE', new => 'x' })->{text},
        qr/does not occur/, 'a missing snippet is refused';
    like Amin::AI::Tools->run(name => 'patch',
        args => { path => 'lib/App.pm', old => '', new => 'x' })->{text},
        qr/snippet to replace is empty/, 'an empty search is refused';
    like Amin::AI::Tools->run(name => 'patch',
        args => { path => 'missing.txt', old => 'x', new => 'y' })->{text},
        qr/Not a file/, 'patching a missing file is refused';
    is slurp("$WS/lib/App.pm"), "package App;\nmy \$one = ONE;\nmy \$two = ONE;\n",
        'the refused patches left the file alone';
}

# ── what a gate names ───────────────────────────────────────────────────
{
    is Amin::AI::Tools->target('write', { path => 'lib/App.pm' }), 'lib/App.pm',
        'a write names its path';
    is Amin::AI::Tools->target('exec', { argv => [qw(prove -q t/)] }), 'prove -q t/',
        'an exec names its command';
    is Amin::AI::Tools->target('search', { pattern => 'x' }), 'x',
        'a search names its pattern';
    is Amin::AI::Tools->summary('write', { path => 'a.pm' }), 'write a.pm',
        'the summary is one line';
}

# ── exec: argv and cwd are validated before anything runs ───────────────
{
    for my $bad (
        [{},                  qr/non-empty array/],
        [{ argv => 'ls' },    qr/non-empty array/],
        [{ argv => [] },      qr/non-empty array/],
        [{ argv => [''] },    qr/short string/],
        [{ argv => ["a\0b"] }, qr/short string/],
    ) {
        like Amin::AI::Tools->run(name => 'exec', args => $bad->[0])->{text},
            $bad->[1], 'a bad argv is refused';
    }
    like Amin::AI::Tools->run(name => 'exec',
        args => { argv => ['ls'], dir => '../..' })->{text},
        qr/escapes/, 'a working directory cannot escape';
    like Amin::AI::Tools->run(name => 'exec',
        args => { argv => ['ls'], dir => 'notes.txt' })->{text},
        qr/not a directory/, 'the working directory must be one';
}

# ── exec builds a sandbox profile, not a host shell ─────────────────────
{
    my $xml = '';
    local $Amin::AI::Tools::EXEC_RUN = sub {
        $xml = shift;
        return { ok => 1, text => 'ran' };
    };
    my $r = Amin::AI::Tools->run(name => 'exec',
        args => { argv => ['echo', 'a&b<c'], dir => 'lib' });
    my $real = Amin::AI::Tools->_root_real;
    is $r->{text}, 'ran', 'the hook result flows back';

    like $xml, qr{<amin:sandbox[^>]*landlock_rw="\Q$real\E"}s,
        'the workspace is the only writable tree';
    like $xml, qr{landlock_ro="[^"]*/usr/bin}, 'the system dirs are read-only';
    like $xml, qr{cpu_max="10000 100000"}, 'a cpu budget rides the profile';
    like $xml, qr{memory_max="536870912"}, '... and a memory budget';
    like $xml, qr{<amin:shell dir="\Q$real\E/lib"/>}, 'the command starts in the chosen dir';
    like $xml, qr{<amin:argv>echo</amin:argv>}, 'the program is one argv entry';
    like $xml, qr{<amin:argv>a&amp;b&lt;c</amin:argv>}, '... escaped, never interpreted';
    like $xml, qr{<amin:env>PATH=}, 'a bare PATH is the whole environment';
    unlike $xml, qr/<amin:zcap/, 'a tool run carries no capability token';
}

# ── exec fails closed where the kernel cannot confine it ────────────────
{
    my $r = Amin::AI::Tools->run(name => 'exec', args => { argv => ['echo', 'hi'] });
    is ref $r, 'HASH', 'exec returns a result';
    like $r->{text}, qr/\S/, '... with something to read';
    if ($^O eq 'linux') {
        like $r->{text}, qr/hi|sandbox refused/,
            'on linux the command runs under landlock or is refused';
    }
    else {
        is $r->{ok}, 0, 'exec does not run unconfined';
        like $r->{text}, qr/sandbox refused/, '... and says the sandbox refused';
        like $r->{text}, qr/landlock|cgroups|ABI|aminexec/i,
            '... citing the missing confinement';
    }
}

done_testing;
