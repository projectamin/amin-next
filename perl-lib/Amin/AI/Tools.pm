package Amin::AI::Tools;
use v5.38; use warnings; use utf8; use experimental 'signatures';

use Cwd ();
use File::Basename qw(basename dirname);
use File::Path qw(make_path);

# ═══════════════════════════════════════════════════════════════════════════
# Amin::AI::Tools — the workspace tools a chat model may call.
#
# The app layer decides which directory a chat may touch — a declared project,
# or a per-chat scratch folder until one is declared — and binds it with
# ->at($dir), which returns an Amin::AI::Tools::Workspace jail.  There is no
# ambient root: nothing is read from the environment, and without a jail there
# are no tools at all, so there is no path to guess.  Reads are free; writes,
# patches and exec are gated by the approvals store in the app layer — this
# module only executes what it is handed.
#
# exec does not fork the host shell.  It builds a profile with one
# <amin:sandbox> scope and one <amin:exec> and runs it through the machine in
# run mode, so cgroup limits, landlock and the sandbox guard apply exactly as
# they do for any other Amin command.  Where the kernel ABI is missing the
# sandbox fails closed (aminexec exits -4097) and the command never runs.
# ═══════════════════════════════════════════════════════════════════════════

use constant AMIN_NS      => 'http://projectamin.org/ns/2026/';
use constant EXEC_TIMEOUT => 30;
use constant READ_BYTES   => 262144;
use constant WRITE_BYTES  => 1048576;
use constant OUT_BYTES    => 16384;
use constant ERR_BYTES    => 4096;
use constant LIST_MAX     => 200;
use constant SEARCH_MAX   => 50;

our $EXEC_RUN;    # test hook: ($profile_xml) -> { ok, text }

# The interpreter/bin surface exec may reach.  The workspace itself is the only
# writable tree; everything else a command may touch is read-only.
my @RO_DIRS = qw(
    /usr/bin /bin /usr/sbin /sbin /usr/local/bin /opt/homebrew/bin
    /usr/lib /lib /usr/share
);

# ── tools the model sees ────────────────────────────────────────────────
sub declarations ($class) {
    return [
        { name => 'list',
          description => 'List a directory in the workspace. Paths are relative to the workspace root.',
          parameters  => { type => 'object', properties => {
              path  => { type => 'string',  description => 'directory, default the root' },
              depth => { type => 'integer', description => 'levels to walk, 1-3', minimum => 1, maximum => 3 },
          }, required => [] } },
        { name => 'read',
          description => 'Read a text file in the workspace. Returns numbered lines.',
          parameters  => { type => 'object', properties => {
              path   => { type => 'string',  description => 'file path relative to the root' },
              offset => { type => 'integer', description => 'first line (1-based)' },
              limit  => { type => 'integer', description => 'how many lines (default 400, max 2000)' },
          }, required => ['path'] } },
        { name => 'search',
          description => 'Search file contents in the workspace with a Perl regular expression.',
          parameters  => { type => 'object', properties => {
              pattern => { type => 'string',  description => 'regular expression' },
              glob    => { type => 'string',  description => 'file name suffix filter, e.g. .pm or .md' },
              max     => { type => 'integer', description => 'matches to return (default 20)' },
          }, required => ['pattern'] } },
        { name => 'write',
          description => 'Create or overwrite a workspace file. The user must approve each write.',
          parameters  => { type => 'object', properties => {
              path    => { type => 'string', description => 'file path relative to the root' },
              content => { type => 'string', description => 'complete file contents' },
          }, required => ['path', 'content'] } },
        { name => 'patch',
          description => 'Replace one unique snippet in a workspace file. The user must approve each patch.',
          parameters  => { type => 'object', properties => {
              path => { type => 'string', description => 'file path relative to the root' },
              old  => { type => 'string', description => 'exact text to replace (must occur once)' },
              new  => { type => 'string', description => 'replacement text, may be empty' },
          }, required => ['path', 'old', 'new'] } },
        { name => 'exec',
          description => 'Run a command inside the sandboxed workspace. The user must approve it.',
          parameters  => { type => 'object', properties => {
              argv => { type => 'array', items => { type => 'string' },
                        description => 'program and arguments, no shell' },
              dir  => { type => 'string', description => 'working directory, relative to the root' },
          }, required => ['argv'] } },
    ];
}

sub names ($class) { map { $_->{name} } $class->declarations->@* }

sub needs_approval ($class, $name) {
    return $name =~ /\A(?:write|patch|exec)\z/ ? 1 : 0;
}

# ── binding a jail ─────────────────────────────────────────────────────
# The path is always explicit: the app layer passes the declared project or the
# chat's scratch folder, and a directory that does not exist binds nothing.
# There is deliberately no environment variable to inherit.
sub at ($class, $path) {
    return undef unless defined $path && length $path;
    return undef if $path =~ /\0/;
    my $real = Cwd::realpath($path);
    return undef unless defined $real && -d $real;
    return bless { root => $real }, 'Amin::AI::Tools::Workspace';
}

sub root ($self) {
    my $root = ref $self ? ($self->{root} // '') : '';
    return '' unless length $root;
    my $real = Cwd::realpath($root);
    return defined $real && -d $real ? $real : '';
}

sub enabled ($self) { $self->_root_real ? 1 : 0 }

sub _root_real ($self) {
    return undef unless ref $self;
    my $root = $self->{root} // '';
    return undef unless length $root;
    my $real = Cwd::realpath($root);
    return defined $real && -d $real ? $real : undef;
}

# Resolve a model-supplied relative path.  `..` never survives, absolute paths
# are refused, and the deepest existing ancestor is realpath'd so a symlink
# inside the workspace cannot point the read or write outside it.
sub _resolve ($class, $rel) {
    my $root = $class->_root_real;
    return (undef, 'No workspace is bound to this chat.') unless $root;
    return (undef, 'A path is required.') unless defined $rel && length $rel;
    return (undef, 'NUL byte in path.') if $rel =~ /\0/;
    return (undef, 'Absolute paths are outside the workspace.') if $rel =~ m{\A/};
    my @parts;
    for my $seg (split m{/+}, $rel) {
        next if $seg eq '' || $seg eq '.';
        return (undef, 'Path escapes the workspace.') if $seg eq '..';
        push @parts, $seg;
    }
    return ($root) unless @parts;

    my $path  = join '/', $root, @parts;
    my $probe = $path;
    my @tail;
    while (!-e $probe && $probe ne $root) {
        unshift @tail, basename($probe);
        my $up = dirname($probe);
        last if $up eq $probe;
        $probe = $up;
    }
    my $real = Cwd::realpath($probe);
    return (undef, 'Path escapes the workspace.')
        unless defined $real && ($real eq $root || index($real, "$root/") == 0);
    return (@tail ? join('/', $real, @tail) : $real);
}

sub _relative ($class, $path) {
    my $root = $class->_root_real // '';
    return '' unless length $root && length $path;
    (my $rel = $path) =~ s{\A\Q$root\E/?}{};
    return $rel;
}

# ── the page's window on the workspace ─────────────────────────────────
# The panes are the user's own view, not a model call: browse returns one
# directory's entries and project a one-line summary, both confined by the same
# _resolve every tool uses, so a browse URL cannot walk out either.
sub browse ($class, $rel = '.') {
    my ($dir, $err) = $class->_resolve($rel);
    return { ok => 0, err => $err } if $err;
    return { ok => 0, err => 'Not a directory.' } unless -d $dir;
    opendir my $dh, $dir or return { ok => 0, err => 'Could not read that directory.' };
    my @names = sort grep { $_ ne '.' && $_ ne '..' } readdir $dh;
    closedir $dh;
    my @entries;
    for my $n (@names) {
        last if @entries >= LIST_MAX;
        my $full   = "$dir/$n";
        my $is_dir = -d $full && !-l $full;
        push @entries, {
            name => $n,
            rel  => $class->_relative($full),
            dir  => $is_dir ? 1 : 0,
            size => $is_dir ? 0 : (-s $full // 0),
        };
    }
    return { ok => 1, dir => $class->_relative($dir), entries => \@entries };
}

sub project ($class) {
    my $root = $class->_root_real or return undef;
    my $b    = $class->browse('.');
    my @e    = @{ $b->{entries} // [] };
    return {
        name  => basename($root),
        path  => $root,
        dirs  => scalar(grep { $_->{dir} } @e),
        files => scalar(grep { !$_->{dir} } @e),
    };
}

# ── execution ──────────────────────────────────────────────────────────
# { ok => 0|1, text => … } — the text is what the model reads next.
sub run ($class, %call) {
    my $name = $call{name} // '';
    my $args = ref $call{args} eq 'HASH' ? $call{args} : {};
    my $m = "_tool_$name";
    return { ok => 0, text => "Unknown tool '$name'." } unless $name =~ /\A[a-z]+\z/ && $class->can($m);
    return $class->$m($args);
}

sub _tool_list ($class, $a) {
    my $want = length($a->{path} // '') ? $a->{path} : '.';
    my ($dir, $err) = $class->_resolve($want);
    return { ok => 0, text => $err } if $err;
    return { ok => 0, text => 'Not a directory: ' . $class->_relative($dir) } unless -d $dir;
    my $depth = int($a->{depth} // 1);
    $depth = 1 if $depth < 1;
    $depth = 3 if $depth > 3;

    my @lines;
    my $walk; $walk = sub ($p, $level) {
        return if @lines >= LIST_MAX;
        opendir my $dh, $p or return;
        my @names = sort grep { $_ ne '.' && $_ ne '..' } readdir $dh;
        closedir $dh;
        for my $n (@names) {
            last if @lines >= LIST_MAX;
            my $full = "$p/$n";
            my $rel  = $class->_relative($full);
            if (-d $full && !-l $full) {
                push @lines, "$rel/";
                $walk->($full, $level + 1) if $level < $depth;
            }
            elsif (-l $full) { push @lines, "$rel -> " . (readlink($full) // '?') }
            else {
                my $size = -s $full // 0;
                push @lines, sprintf('%s (%d B)', $rel, $size);
            }
        }
        return;
    };
    $walk->($dir, 1);
    my $rel = $class->_relative($dir);
    my $head = length $rel ? "$rel:" : 'workspace root:';
    my $text = join "\n", $head, (@lines ? @lines : '(empty)');
    return { ok => 1, text => $text, count => scalar @lines };
}

sub _tool_read ($class, $a) {
    my ($path, $err) = $class->_resolve($a->{path} // '');
    return { ok => 0, text => $err } if $err;
    return { ok => 0, text => 'Not a file: ' . $class->_relative($path) } unless -f $path;
    my $size = -s $path // 0;
    return { ok => 0, text => 'That file is too large to read (' . $size . ' B).' } if $size > READ_BYTES;

    open my $fh, '<:raw', $path or return { ok => 0, text => "Could not open $a->{path}: $!" };
    my $bytes = do { local $/; <$fh> };
    close $fh;
    $bytes //= '';
    return { ok => 0, text => 'That file looks binary.' } if $bytes =~ /\0/;
    utf8::decode($bytes);

    my @lines = split /\n/, $bytes, -1;
    pop @lines if @lines && $lines[-1] eq '';
    my $offset = int($a->{offset} // 1);
    $offset = 1 if $offset < 1;
    my $limit = int($a->{limit} // 400);
    $limit = 1 if $limit < 1;
    $limit = 2000 if $limit > 2000;

    my $from = $offset - 1;
    return { ok => 1, text => sprintf('%s: line %d is past the end (%d lines).',
        $a->{path}, $offset, scalar @lines), count => 0 } if $from >= @lines;

    my $to = $from + $limit - 1;
    $to = $#lines if $to > $#lines;
    my @out;
    for my $i ($from .. $to) {
        push @out, sprintf('%5d  %s', $i + 1, $lines[$i]);
    }
    my $more = $to < $#lines ? sprintf("\n(%d more lines; read with offset=%d)",
        $#lines - $to, $to + 2) : '';
    return { ok => 1, text => join("\n", @out) . $more, count => scalar @out,
             lines => scalar @lines };
}

sub _tool_search ($class, $a) {
    my $root = $class->_root_real;
    return { ok => 0, text => 'No workspace is bound to this chat.' } unless $root;
    my $pat = $a->{pattern} // '';
    return { ok => 0, text => 'A pattern is required.' } unless length $pat;
    my $re = eval { qr/$pat/ };
    return { ok => 0, text => 'That is not a valid regular expression.' } unless $re;
    my $glob = $a->{glob} // '';
    my $max  = int($a->{max} // 20);
    $max = 1 if $max < 1;
    $max = SEARCH_MAX if $max > SEARCH_MAX;

    my @hits;
    my $walk; $walk = sub ($dir) {
        return if @hits >= $max;
        opendir my $dh, $dir or return;
        my @names = sort grep { $_ ne '.' && $_ ne '..' } readdir $dh;
        closedir $dh;
        for my $n (@names) {
            last if @hits >= $max;
            next if $n eq '.git' || $n eq 'node_modules' || $n eq '.amin-ai';
            my $full = "$dir/$n";
            if (-d $full && !-l $full) { $walk->($full); next }
            next if -l $full || !-f $full;
            next if length $glob && $n !~ /\Q$glob\E\z/;
            next if (-s $full // 0) > READ_BYTES;
            open my $fh, '<:raw', $full or next;
            my $bytes = do { local $/; <$fh> };
            close $fh;
            next if !defined $bytes || $bytes =~ /\0/;
            utf8::decode($bytes);
            my $i = 0;
            for my $line (split /\n/, $bytes) {
                $i++;
                next unless $line =~ $re;
                (my $show = $line) =~ s/\A\s+|\s+\z//g;
                push @hits, sprintf('%s:%d: %s', $class->_relative($full), $i, substr($show, 0, 200));
                last if @hits >= $max;
            }
        }
        return;
    };
    $walk->($root);
    return { ok => 1, text => @hits ? join("\n", @hits) : 'No matches.', count => scalar @hits };
}

sub _tool_write ($class, $a) {
    my ($path, $err) = $class->_resolve($a->{path} // '');
    return { ok => 0, text => $err } if $err;
    my $content = $a->{content} // '';
    return { ok => 0, text => 'Content is required (use a string; it may be empty).' }
        unless defined $a->{content};
    return { ok => 0, text => 'That file is too large to write (' . length($content) . ' B).' }
        if length $content > WRITE_BYTES;

    my $dir = dirname($path);
    make_path($dir) unless -d $dir;
    return { ok => 0, text => 'Could not create the parent directory.' } unless -d $dir;
    return { ok => 0, text => 'Could not write the file.' } unless _write_file($path, $content);
    my $rel = $class->_relative($path);
    return { ok => 1, text => "Wrote $rel (" . length($content) . ' B).', path => $rel };
}

sub _tool_patch ($class, $a) {
    my ($path, $err) = $class->_resolve($a->{path} // '');
    return { ok => 0, text => $err } if $err;
    return { ok => 0, text => 'Not a file: ' . $class->_relative($path) } unless -f $path;
    my $old = $a->{old} // '';
    my $new = $a->{new} // '';
    return { ok => 0, text => 'The snippet to replace is empty.' } unless length $old;
    return { ok => 0, text => 'That file is too large to patch.' } if (-s $path // 0) > WRITE_BYTES;

    open my $fh, '<:raw', $path or return { ok => 0, text => "Could not open $a->{path}: $!" };
    my $bytes = do { local $/; <$fh> };
    close $fh;
    $bytes //= '';
    utf8::decode($bytes);

    my $count = () = $bytes =~ /\Q$old\E/g;
    return { ok => 0, text => 'That snippet does not occur in ' . $class->_relative($path) . '.' }
        unless $count;
    return { ok => 0, text => "That snippet occurs $count times; make it unique first." }
        if $count > 1;

    my $at = index($bytes, $old);
    my $line = 1 + (() = substr($bytes, 0, $at) =~ /\n/g);
    substr($bytes, $at, length $old) = $new;
    return { ok => 0, text => 'Could not write the file.' } unless _write_file($path, $bytes);
    my $rel = $class->_relative($path);
    return { ok => 1, text => "Patched $rel at line $line.", path => $rel, line => $line };
}

sub _tool_exec ($class, $a) {
    my $root = $class->_root_real;
    return { ok => 0, text => 'No workspace is bound to this chat.' } unless $root;
    my $argv = $a->{argv};
    return { ok => 0, text => 'argv must be a non-empty array of strings.' }
        unless ref $argv eq 'ARRAY' && @$argv && @$argv <= 64;
    for my $t (@$argv) {
        return { ok => 0, text => 'Each argv entry must be a short string.' }
            unless defined $t && !ref $t && length $t && length($t) <= 4096 && $t !~ /\0/;
    }
    my $want = length($a->{dir} // '') ? $a->{dir} : '.';
    my ($dir, $err) = $class->_resolve($want);
    return { ok => 0, text => $err } if $err;
    return { ok => 0, text => 'The working directory is not a directory.' } unless -d $dir;

    my $xml = _exec_profile($root, $dir, $argv);
    return $EXEC_RUN->($xml) if $EXEC_RUN;    # test hook

    require Amin::Machine::Dispatcher;
    require Amin::Log::Standard;
    my $sink = Amin::AI::Tools::Sink->new;
    my $timeout = 0;
    my $ok = eval {
        local $SIG{ALRM} = sub { $timeout = 1; die "timeout\n" };
        alarm EXEC_TIMEOUT;
        Amin::Machine::Dispatcher->run(
            mode         => 'run',
            source_xml   => $xml,
            Handler      => $sink,
            Log          => Amin::Log::Standard->new(stderr => 0),
            machine_spec => $class->_exec_spec(),
        );
        alarm 0;
        1;
    };
    alarm 0;
    return { ok => 0, text => 'The command timed out after ' . EXEC_TIMEOUT . 's.' } if $timeout;
    return { ok => 0, text => 'The command could not be dispatched.' } unless $ok;
    return _exec_text($sink);
}

sub _exec_spec ($class) {
    my $meta = { position => 'middle', element => 'exec', namespace => AMIN_NS };
    my $sb   = { position => 'middle', element => 'sandbox', namespace => AMIN_NS };
    return {
        allowed => { 'Amin::Command::Exec' => $meta, 'Amin::Sandbox' => $sb },
        filters => [
            { class => 'Amin::Sandbox',     meta => $sb },
            { class => 'Amin::Command::Exec', meta => $meta },
        ],
    };
}

sub _exec_profile ($root, $dir, $argv) {
    my $e = sub {
        my $s = shift // '';
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
        return $s;
    };
    my $ro = join ':', @RO_DIRS;
    my $args = join '', map { '<amin:argv>' . $e->($_) . '</amin:argv>' } @$argv;
    return qq{<?xml version="1.0" encoding="UTF-8"?>\n}
        . '<amin:profile xmlns:amin="' . AMIN_NS . qq{">\n}
        . '  <amin:sandbox landlock_ro="' . $e->($ro) . '" landlock_rw="' . $e->($root)
        . qq{" cpu_max="10000 100000" memory_max="536870912" pids_max="64">\n}
        . '    <amin:exec><amin:shell dir="' . $e->($dir) . qq{"/>$args}
        . '<amin:env>PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</amin:env>'
        . qq{</amin:exec>\n  </amin:sandbox>\n</amin:profile>\n};
}

sub _exec_text ($sink) {
    my $st   = $sink->{status} // {};
    my $kind = $sink->{exit_kind} // $st->{exit_kind} // '';
    my $rc     = defined $st->{rc} ? $st->{rc} : '';
    my $detail = $st->{detail} // '';
    if ($kind eq 'sandbox_missing_abi' || $kind eq 'sandbox_violation'
            || $kind eq 'net_missing_abi'
            || ($detail ne '' && $rc ne '' && $rc ne '0')) {
        my $why = $detail;
        $why = _clip($sink->{err}, ERR_BYTES) unless length $why;
        $why =~ s/\s+\z//;
        if (!length $why && $kind eq 'sandbox_missing_abi' && $^O ne 'linux') {
            $why = "this host has no kernel sandbox ABI for filesystem confinement ($^O); exec is allowed only where landlock/cgroups are available";
        }
        return { ok => 0, text => "The sandbox refused to run the command: "
            . (length $why ? $why : $kind) };
    }
    my $text = '';
    if (length $sink->{out}) {
        $text .= "--- out ---\n" . _clip($sink->{out}, OUT_BYTES) . "\n";
    }
    if (length $sink->{err}) {
        $text .= "--- err ---\n" . _clip($sink->{err}, ERR_BYTES) . "\n";
    }
    $text .= '(no output)';
    $text .= "\n[exit $rc" . (length $kind ? " $kind" : '') . ']';
    return { ok => ($rc eq '0' ? 1 : 0), text => $text, rc => $rc };
}

sub _clip ($s, $max) {
    $s //= '';
    utf8::decode($s);
    return $s if length($s) <= $max;
    return substr($s, 0, $max) . sprintf("\n(%d B elided)", length($s) - $max);
}

sub _write_file ($path, $content) {
    $content = '' unless defined $content;
    utf8::encode($content);
    my $tmp = "$path.$$.tmp";
    open my $fh, '>:raw', $tmp or return 0;
    print {$fh} $content or do { close $fh; unlink $tmp; return 0 };
    close $fh or do { unlink $tmp; return 0 };
    chmod 0644, $tmp;
    return rename $tmp, $path;
}

# ── approval bookkeeping ───────────────────────────────────────────────
# What the gate names, and what it shows before the user decides.
sub target ($class, $name, $args) {
    $args //= {};
    return $args->{path} // '' if $name =~ /\A(?:read|write|patch|list)\z/;
    return $args->{pattern} // '' if $name eq 'search';
    if ($name eq 'exec') {
        my $argv = $args->{argv};
        return ref $argv eq 'ARRAY' ? join(' ', map { _arg($_) } @$argv) : '';
    }
    return '';
}

# A gate label must read the way the command will run: one token containing
# spaces must not look like two commands.  Plain words stay bare; anything
# else is POSIX single-quoted, with embedded quotes escaped.
sub _arg ($s) {
    $s = '' unless defined $s;
    return q{''} unless length $s;
    return $s if $s =~ m{\A[A-Za-z0-9_.,:/@%+=-]+\z};
    (my $q = $s) =~ s/'/'"'"'/g;
    return qq{'} . $q . qq{'};
}

sub summary ($class, $name, $args) {
    $args //= {};
    my $target = $class->target($name, $args);
    return sprintf('%s: %s', $name, $target) if $name eq 'exec';
    return sprintf('%s %s', $name, $target) if $name eq 'write' || $name eq 'patch';
    return sprintf('%s %s', $name, $target);
}

# ═══════════════════════════════════════════════════════════════════════════
# Amin::AI::Tools::Workspace — one bound directory and the tools that act in
# it.  It is the declaration class above, but bound: every path the model
# supplies resolves against {root} and nothing else.
# ═══════════════════════════════════════════════════════════════════════════
package Amin::AI::Tools::Workspace;
use v5.38; use warnings; use utf8; use experimental 'signatures';
our @ISA = ('Amin::AI::Tools');

1;

# ── the SAX sink exec runs into ────────────────────────────────────────
package Amin::AI::Tools::Sink;
use v5.38; use warnings; use utf8; use experimental 'signatures';
use parent 'XML::SAX::Base';

sub new ($class) {
    my $self = $class->SUPER::new();
    @$self{qw(out err chan kind status exit_kind)} = ('', '', '', '', {}, '');
    return $self;
}

sub _attrs ($el) {
    my %a;
    for my $at (values %{ $el->{Attributes} // {} }) {
        my $n = $at->{LocalName} // $at->{Name} // '';
        $a{$n} = $at->{Value} // '' if length $n;
    }
    return \%a;
}

sub start_element ($self, $el) {
    my $ln = $el->{LocalName} // '';
    if ($ln eq 'result') {
        my $a = _attrs($el);
        $self->{kind} = $a->{kind} // '';
    }
    elsif ($ln eq 'status') {
        $self->{status} = _attrs($el);
    }
    elsif ($ln eq 'stream') {
        my $a = _attrs($el);
        $self->{chan} = $a->{channel} // '';
    }
    return;
}

sub end_element ($self, $el) {
    my $ln = $el->{LocalName} // '';
    $self->{exit_kind} = $self->{status}{exit_kind} // ''
        if $ln eq 'status';
    $self->{chan} = '' if $ln eq 'stream';
    return;
}

sub characters ($self, $c) {
    my $d = $c->{Data} // '';
    return unless length $d;
    my $ch = $self->{chan};
    $self->{out} .= $d if $ch eq 'out';
    $self->{err} .= $d if $ch eq 'err';
    return;
}

1;
