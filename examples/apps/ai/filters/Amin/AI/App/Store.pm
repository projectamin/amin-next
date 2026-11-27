package Amin::AI::App::Store;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use XML::LibXML;
use File::Path qw(make_path);
use File::Basename qw(basename);
use Encode qw(encode_utf8);
use Cwd ();

# Everything the app keeps lives in ~/.amin-ai (AMIN_AI_HOME overrides):
#   provider.xml  the chosen provider + key (0600)
#   catalog.xml   the music models discovered from that provider (no key)
#   project.xml   the directory a chat works in, declared by the user
#   takes/        finished audio, served by the /audio/:name file route
#   takes.tsv     one line per take: time, file, mime, model, style, prompt, lyrics
#   sessions/     chat transcripts (added with the chat surface)
# The key is read only by key(); provider() reports whether one is set.

use constant AMIN_NS => 'http://projectamin.org/ns/2026/';
use constant AI_NS   => 'http://projectamin.org/ns/ai/1';
use constant APP_NS  => 'urn:projectamin:app:ai';

# The settings UI names a provider and nothing else: api/base are the preset's.
# A provider is a known hop, never a free-form endpoint from the form.
my %PRESET = (
    openai     => { label => 'OpenAI',           api => 'openai',     base => 'https://api.openai.com/v1' },
    anthropic  => { label => 'Anthropic',        api => 'anthropic',  base => 'https://api.anthropic.com/v1' },
    openrouter => { label => 'OpenRouter',       api => 'openrouter', base => 'https://openrouter.ai/api/v1' },
    deepinfra  => { label => 'DeepInfra',        api => 'deepinfra',  base => 'https://api.deepinfra.com' },
    stub       => { label => 'Stub (offline)',   api => 'stub',       base => '' },
);

my $MIGRATED = 0;
sub _migrate ($new) {
    return if $MIGRATED++;
    my $legacy = ($ENV{HOME} // '') . '/.amin-music';
    return unless -d $legacy && !-e $new;
    rename $legacy, $new;
    return;
}

sub home ($c) {
    my $h = $ENV{AMIN_AI_HOME} // '';
    return $h if length $h;
    return '' unless length($ENV{HOME} // '');
    my $new = $ENV{HOME} . '/.amin-ai';
    _migrate($new);
    return $new;
}
sub takes_dir ($c) { $c->home . '/takes' }
sub sessions_dir ($c) { $c->home . '/sessions' }
sub _ppath    ($c) { $c->home . '/provider.xml' }
sub _cpath    ($c) { $c->home . '/catalog.xml' }
sub _ccpath   ($c) { $c->home . '/catalog.chat.xml' }
sub _tpath    ($c) { $c->home . '/takes.tsv' }
sub _rpath    ($c) { $c->home . '/roster.xml' }
sub _apath    ($c) { $c->home . '/approvals.xml' }
sub _pjpath   ($c) { $c->home . '/project.xml' }

sub ready ($c) { length($ENV{AMIN_AI_HOME} // '') || length($ENV{HOME} // '') ? 1 : 0 }

# The product this process serves.  bin/axa mirrors --profile into the
# environment exactly so a filter reads the same answer the route table did;
# `ai` is the full workspace, `music` the bench alone.
sub profile ($c) {
    my $p = $ENV{AMIN_APP_PROFILE} // '';
    return $p =~ /\A[a-z0-9][a-z0-9_-]{0,31}\z/ ? $p : 'ai';
}

sub preset ($c, $id) {
    return undef unless defined $id && length $id;
    return $PRESET{ lc $id } ? { %{ $PRESET{ lc $id } } } : undef;
}

sub presets ($c) {
    return [ map { { id => $_, %{ $PRESET{$_} } } } sort keys %PRESET ];
}

# ── the project a chat works in ────────────────────────────────────────
# A declaration, not an ambient setting: project.xml holds one absolute path
# the user chose, and until it exists each chat works in its own scratch
# folder.  Nothing is read from the environment.
sub project ($c) {
    my $path = $c->_pjpath;
    return undef unless -f $path;
    my $doc = _load($path) or return undef;
    my ($root) = $doc->findnodes('/*[local-name()="project"]') or return undef;
    my $decl = eval { $root->getAttribute('path') } // '';
    return undef unless length $decl;
    my $real = Cwd::realpath($decl);
    return { path => $real, name => basename($real), declared => $decl }
        if defined $real && -d $real;
    return { path => $decl, name => basename($decl), declared => $decl, missing => 1 };
}

sub set_project ($c, $path) {
    return { err => 'HOME is not set; nowhere to keep the project.' } unless $c->ready;
    my $decl = _clean($path);
    if (!length $decl) {
        unlink $c->_pjpath;
        return { ok => 1, notice => 'Closed the project; chats work in their scratch folders.' };
    }
    return { err => 'The project path must be absolute.' } unless $decl =~ m{\A/};
    return { err => 'That path is too long.' } if length $decl > 4096;
    my $real = Cwd::realpath($decl);
    return { err => 'That folder does not exist.' } unless defined $real && -d $real;
    my $doc = XML::LibXML->load_xml(string => '<app:project xmlns:app="' . APP_NS . '"/>');
    my ($root) = $doc->findnodes('/*[local-name()="project"]');
    $root->setAttribute(path => $real);
    return { err => 'Could not write the project.' }
        unless _save_doc($c, $c->_pjpath, $doc);
    return { ok => 1, path => $real, name => basename($real),
             notice => 'Opened ' . basename($real) . '.' };
}

sub _load ($path) { return eval { XML::LibXML->load_xml(location => $path, no_blanks => 1) } }

sub provider ($c) {
    my %out = ( id => '', api => '', base => '', music => '', chat => '', key_set => 0 );
    my $doc = -f $c->_ppath ? _load($c->_ppath) : undef;
    return \%out unless $doc;
    my ($p) = $doc->findnodes('//*[local-name()="provider"]') or return \%out;
    for my $k (qw(id api base music chat)) {
        my $v = eval { $p->getAttribute($k) };
        $out{$k} = $v if defined $v;
    }
    my $key = eval { $p->getAttribute('key') };
    $out{key_set} = defined $key && length $key ? 1 : 0;
    return \%out;
}

sub key ($c) {
    my $doc = -f $c->_ppath ? _load($c->_ppath) : undef;
    return '' unless $doc;
    my ($p) = $doc->findnodes('//*[local-name()="provider"]') or return '';
    return eval { $p->getAttribute('key') } // '';
}

sub _clean ($s) {
    $s //= '';
    $s =~ s/[\x00-\x1F\x7F]//g;
    $s =~ s/\A\s+|\s+\z//g;
    return $s;
}

# provider= (a preset id) and key= are the whole form.  api/base come from the
# preset; the model selection belongs to the discovered catalog, so it survives
# a key change but is dropped when the provider itself changes.
sub save_provider ($c, %f) {
    return { err => 'HOME is not set; nowhere to keep settings.' } unless $c->ready;
    my $id  = _clean($f{provider});
    return { err => 'Choose a provider.' } unless length $id;
    my $pre = $PRESET{ lc $id } or return { err => 'Unknown provider.' };
    $id = lc $id;

    my $new  = _clean($f{key});
    my $drop = ($f{remove_key} // '') =~ /\A(?:1|on|true|yes)\z/i;
    my $key  = $drop ? '' : (length $new ? $new : $c->key);
    my $old  = $c->provider;
    my $same = ($old->{id} // '') eq $id;
    my $music = $same ? ($old->{music} // '') : '';
    my $chat  = $same ? ($old->{chat}  // '') : '';

    my $wrote = _write_provider($c, $id, $pre, $music, $chat, $key);
    return $wrote if $wrote->{err};

    # A different provider or a removed key makes the cached catalog stale.
    $c->drop_catalog if $drop || ($old->{id} // '') ne $id;
    return { ok => 1, notice => 'Saved provider.xml.' };
}

# The model the composer used last is the one to preselect next time; the key
# is preserved (and never touched by this path).  `kind` is music (the bench)
# or chat (the workspace); each keeps its own last choice.
sub remember_model ($c, $id, %o) {
    my $kind = $o{kind} // 'music';
    return { err => 'Unknown model kind.' } unless $kind =~ /\A(?:chat|music)\z/;
    $id = _clean($id);
    return { err => 'No model to remember.' } unless length $id;
    my $p = $c->provider;
    return { err => 'Choose a provider first.' } unless length $p->{id};
    my $pre = $PRESET{ $p->{id} } or return { err => 'Unknown provider.' };
    my %m = (music => $p->{music} // '', chat => $p->{chat} // '');
    $m{$kind} = $id;
    return _write_provider($c, $p->{id}, $pre, $m{music}, $m{chat}, $c->key);
}

sub _write_provider ($c, $id, $pre, $music, $chat, $key) {
    my $doc = XML::LibXML->load_xml(string =>
        '<amin:profile xmlns:amin="' . AMIN_NS . '" xmlns:ai="' . AI_NS . '">'
      . '<ai:provider/></amin:profile>');
    my ($p) = $doc->findnodes('//*[local-name()="provider"]');
    my %v = (id => $id, api => $pre->{api}, base => $pre->{base}, music => $music, chat => $chat, key => $key);
    for my $k (sort keys %v) {
        length $v{$k} ? $p->setAttribute($k, $v{$k}) : $p->removeAttribute($k);
    }
    my $xml = $doc->toString(1);
    $xml .= "\n" unless $xml =~ /\n\z/;
    make_path($c->home) unless -d $c->home;
    return { err => 'Could not write ' . $c->_ppath . '.' }
        unless _write($c->_ppath, encode_utf8($xml), 0600);
    return { ok => 1 };
}

# ── discovered catalogs (no key ever lives here) ───────────────────────
# The bench caches music models, the workspace chat models; same shape, two
# files.  A key change drops both.
sub drop_catalog ($c) {
    unlink $c->_cpath  if -f $c->_cpath;
    unlink $c->_ccpath if -f $c->_ccpath;
    return;
}

sub catalog ($c)      { $c->_read_catalog($c->_cpath) }
sub chat_catalog ($c) { $c->_read_catalog($c->_ccpath) }

sub _read_catalog ($c, $path) {
    my %out = ( provider => '', base => '', models => [] );
    my $doc = -f $path ? _load($path) : undef;
    return \%out unless $doc;
    my ($cat) = $doc->findnodes('//*[local-name()="catalog"]') or return \%out;
    for my $k (qw(provider base)) {
        my $v = eval { $cat->getAttribute($k) };
        $out{$k} = $v if defined $v;
    }
    for my $n ($doc->findnodes('//*[local-name()="catalog"]/*[local-name()="model"]')) {
        my $id = eval { $n->getAttribute('id') };
        next unless defined $id && length $id;
        my $name = eval { $n->getAttribute('name') } // '';
        push $out{models}->@*, { id => $id, name => length $name ? $name : $id };
    }
    return \%out;
}

sub save_catalog ($c, $cat) {
    return $c->_write_catalog($c->_cpath, $cat, 'music');
}
sub save_chat_catalog ($c, $cat) {
    return $c->_write_catalog($c->_ccpath, $cat, 'chat');
}

sub _write_catalog ($c, $path, $cat, $kind) {
    return { err => 'HOME is not set; nowhere to keep the catalog.' } unless $c->ready;
    my @models = @{ $cat->{models} // [] };
    my $doc = XML::LibXML->load_xml(string =>
        '<amin:profile xmlns:amin="' . AMIN_NS . '" xmlns:ai="' . AI_NS . '">'
      . '<ai:catalog/></amin:profile>');
    my ($node) = $doc->findnodes('//*[local-name()="catalog"]');
    $node->setAttribute(provider => _clean($cat->{provider}));
    $node->setAttribute(base     => _clean($cat->{base}));
    $node->setAttribute(count    => scalar @models);
    $node->setAttribute(kind     => $kind);
    for my $m (@models) {
        my $id = _clean($m->{id});
        next unless length $id;
        my $child = $doc->createElement('ai:model');
        $child->setAttribute(id       => $id);
        $child->setAttribute(name     => _clean($m->{name}) || $id);
        $child->setAttribute(upstream => $id);
        $child->setAttribute(kind     => $kind);
        $node->appendChild($child);
    }
    my $xml = $doc->toString(1);
    $xml .= "\n" unless $xml =~ /\n\z/;
    make_path($c->home) unless -d $c->home;
    return { err => "Could not write $path." }
        unless _write($path, encode_utf8($xml), 0644);
    return { ok => 1, count => scalar @models };
}

# ── takes ─────────────────────────────────────────────────────────────
sub _esc ($s) { $s //= ''; $s =~ s/\\/\\\\/g; $s =~ s/\t/\\t/g; $s =~ s/\r/\\r/g; $s =~ s/\n/\\n/g; $s }
sub _unesc ($s) {
    $s =~ s/\\(.)/ $1 eq 't' ? "\t" : $1 eq 'n' ? "\n" : $1 eq 'r' ? "\r" : $1 /ge;
    return $s;
}

sub add_take ($c, %t) {
    make_path($c->home) unless -d $c->home;
    open my $fh, '>>:raw', $c->_tpath or return 0;
    print {$fh} join("\t", map { _esc(encode_utf8($_ // '')) } time, @t{qw(file mime model style prompt lyrics)}), "\n";
    close $fh;
    return 1;
}

my @COLS = qw(time file mime model style prompt lyrics);

sub _read_takes ($c) {
    open my $fh, '<:raw', $c->_tpath or return ();
    my @out;
    while (my $l = <$fh>) {
        chomp $l;
        my @f = map { my $v = _unesc($_); utf8::decode($v); $v } split /\t/, $l, -1;
        next unless @f == @COLS;
        my %t; @t{@COLS} = @f;
        push @out, \%t if -f $c->takes_dir . '/' . $t{file};
    }
    return @out;
}

# newest first
sub takes ($c, $limit = 30) {
    my @all = reverse $c->_read_takes;
    return \@all if @all <= $limit;
    return [ @all[0 .. $limit - 1] ];
}

sub take ($c, $file) {
    return undef unless defined $file && $file =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/;
    my ($t) = grep { $_->{file} eq $file } $c->_read_takes;
    return $t;
}

# ── workspace: sessions, roster, approvals ─────────────────────────────
# The chat workspace keeps one file per session, newest-first by its time
# attribute; a `current` pointer names the one the page opens.  The roster is
# the named agents the composer offers; approvals are the decisions tool calls
# are waiting on.  None of these files ever holds a key.

sub _sid_ok ($c, $id) {
    return defined $id && $id =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/ ? 1 : 0;
}
sub _spath   ($c, $id) { $c->sessions_dir . "/$id.xml" }
sub _curpath ($c)      { $c->home . '/current' }

sub _new_id ($c) {
    my @t = localtime(time);
    my $stamp = sprintf('%04d%02d%02d-%02d%02d%02d',
        $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0]);
    for (1 .. 20) {
        my $id = $stamp . '-' . sprintf('%04x', int rand 0x10000);
        return $id unless -e $c->_spath($id);
    }
    return "$stamp-$$";
}

sub _save_doc ($c, $path, $doc, $mode = 0644) {
    my $xml = $doc->toString(1);
    $xml .= "\n" unless $xml =~ /\n\z/;
    make_path($c->home) unless -d $c->home;
    return _write($path, encode_utf8($xml), $mode);
}

# Newest first.  Metadata only — a title, a time, a message count.
sub sessions ($c, $limit = 30) {
    my $dir = $c->sessions_dir;
    opendir my $dh, $dir or return [];
    my @files = grep { /\A([A-Za-z0-9][A-Za-z0-9._-]{0,63})\.xml\z/ } readdir $dh;
    closedir $dh;
    my @out;
    for my $f (sort @files) {
        (my $id = $f) =~ s/\.xml\z//;
        my $doc = _load("$dir/$f") or next;
        my ($root) = $doc->findnodes('/*[local-name()="session"]') or next;
        my @msgs   = $root->findnodes('*[local-name()="msg"]');
        my $title  = eval { $root->getAttribute('title') } // '';
        push @out, {
            id    => $id,
            title => length $title ? $title : 'New chat',
            time  => 0 + (eval { $root->getAttribute('time') } // 0),
            count => scalar @msgs,
        };
    }
    @out = sort { $b->{time} <=> $a->{time} || $b->{id} cmp $a->{id} } @out;
    splice @out, $limit if @out > $limit;
    return \@out;
}

sub session ($c, $id) {
    return undef unless $c->_sid_ok($id) && -f $c->_spath($id);
    my $doc = _load($c->_spath($id)) or return undef;
    my ($root) = $doc->findnodes('/*[local-name()="session"]') or return undef;
    my %s = (
        id       => $id,
        title    => eval { $root->getAttribute('title') } // '',
        time     => 0 + (eval { $root->getAttribute('time') } // 0),
        messages => [],
    );
    for my $n ($root->findnodes('*[local-name()="msg"]')) {
        my $text = $n->textContent // '';
        my %m = (
            role  => eval { $n->getAttribute('role') } // 'user',
            model => eval { $n->getAttribute('model') } // '',
            time  => 0 + (eval { $n->getAttribute('time') } // 0),
            text  => $text,
            call  => eval { $n->getAttribute('call') } // '',
            name  => eval { $n->getAttribute('name') } // '',
        );
        my $cj = eval { $n->getAttribute('calls') } // '';
        if (length $cj) {
            require JSON::PP;
            my $dec = eval { JSON::PP->new->utf8->decode($cj) };
            $m{calls} = $dec if ref $dec eq 'ARRAY' && @$dec;
        }
        next unless length $text || $m{calls};
        push $s{messages}->@*, \%m;
    }
    return \%s;
}

sub current_id ($c) {
    my $path = $c->_curpath;
    if (-f $path) {
        open my $fh, '<:raw', $path or return '';
        my $id = <$fh> // '';
        close $fh;
        $id =~ s/\s+\z//;
        return $id if $c->_sid_ok($id) && -f $c->_spath($id);
    }
    my $list = $c->sessions(1);
    return @$list ? $list->[0]{id} : '';
}

sub select_session ($c, $id) {
    return { err => 'Unknown session.' }
        unless $c->_sid_ok($id) && -f $c->_spath($id);
    return { err => 'Could not record the current session.' }
        unless _write($c->_curpath, encode_utf8("$id\n"), 0644);
    return { ok => 1, session => $id, notice => 'Opened ' . $id . '.' };
}

sub new_session ($c, $title = 'New chat') {
    return { err => 'HOME is not set; nowhere to keep sessions.' } unless $c->ready;
    make_path($c->sessions_dir) unless -d $c->sessions_dir;
    my $id  = $c->_new_id;
    my $doc = XML::LibXML->load_xml(string => '<app:session xmlns:app="' . APP_NS . '"/>');
    my ($root) = $doc->findnodes('/*[local-name()="session"]');
    $root->setAttribute(id    => $id);
    $root->setAttribute(title => _clean($title) || 'New chat');
    $root->setAttribute(time  => time);
    return { err => 'Could not create the session.' }
        unless _save_doc($c, $c->_spath($id), $doc);
    $c->select_session($id);
    return { ok => 1, session => $id, notice => 'Started a new chat.' };
}

# The page always has an open session: the current pointer, else the newest,
# else a fresh one.
sub ensure_session ($c) {
    my $id = $c->current_id;
    return $id if length $id;
    my $res = $c->new_session;
    return $res->{session} // '';
}

sub append_message ($c, $id, %m) {
    return { err => 'Unknown session.' } unless $c->_sid_ok($id) && -f $c->_spath($id);
    my $role = lc($m{role} // 'user');
    return { err => 'Unknown message role.' } unless $role =~ /\A(?:user|assistant|system|tool)\z/;
    my $text = $m{text} // '';
    $text =~ s/\r\n?/\n/g;
    $text =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]//g;
    $text =~ s/\A\s+|\s+\z//g;
    my $calls = ref $m{calls} eq 'ARRAY' ? [ grep { ref $_ eq 'HASH' } @{ $m{calls} } ] : [];
    return { err => 'Write a message first.' } unless length $text || @$calls;
    return { err => 'That message is too long (64 KB).' } if length($text) > 65536;

    my $doc = _load($c->_spath($id)) or return { err => 'Could not read the session.' };
    my ($root) = $doc->findnodes('/*[local-name()="session"]')
        or return { err => 'Could not read the session.' };
    my $node = $doc->createElement('app:msg');
    $node->setAttribute(role => $role);
    $node->setAttribute(time => time);
    $node->setAttribute(model => _clean($m{model})) if length($m{model} // '');
    $node->setAttribute(call => _clean($m{call_id})) if length($m{call_id} // '');
    $node->setAttribute(name => _clean($m{name})) if length($m{name} // '');
    if (@$calls) {
        require JSON::PP;
        my $json = JSON::PP->new->canonical->utf8->encode([ map {
            { id => $_->{id} // '', name => $_->{name} // '', args => $_->{args} // '{}' }
        } @$calls ]);
        $node->setAttribute(calls => $json) if length $json <= 65536;
    }
    $node->appendTextNode($text) if length $text;
    $root->appendChild($node);
    $root->setAttribute(time => time);
    my $title = eval { $root->getAttribute('title') } // '';
    $root->setAttribute(title => _title_of($text))
        if $role eq 'user' && (!length $title || $title eq 'New chat');
    return { err => 'Could not write the session.' }
        unless _save_doc($c, $c->_spath($id), $doc);
    return { ok => 1 };
}

sub _title_of ($text) {
    my ($line) = split /\n/, $text // '', 2;
    $line = _clean($line // '');
    return 'New chat' unless length $line;
    return length($line) > 60 ? substr($line, 0, 59) . '...' : $line;
}

sub _name_ok ($name) {
    return defined $name && $name =~ /\A[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}\z/ ? 1 : 0;
}

sub _roster_doc ($c) {
    if (-f $c->_rpath) {
        my $doc = _load($c->_rpath) or return undef;
        my ($root) = $doc->findnodes('/*[local-name()="roster"]');
        return $doc if $root;
    }
    return XML::LibXML->load_xml(string => '<app:roster xmlns:app="' . APP_NS . '"/>');
}

sub roster ($c) {
    my $doc = -f $c->_rpath ? _load($c->_rpath) : undef;
    return [] unless $doc;
    my ($root) = $doc->findnodes('/*[local-name()="roster"]') or return [];
    my @out;
    for my $n ($root->findnodes('*[local-name()="agent"]')) {
        my $name = eval { $n->getAttribute('name') } // '';
        next unless _name_ok($name);
        push @out, {
            name  => $name,
            model => eval { $n->getAttribute('model') } // '',
            role  => eval { $n->getAttribute('role') } // '',
        };
    }
    return [ sort { $a->{name} cmp $b->{name} } @out ];
}

sub agent ($c, $name) {
    return undef unless _name_ok($name);
    my ($a) = grep { $_->{name} eq $name } @{ $c->roster };
    return $a;
}

sub save_agent ($c, %a) {
    return { err => 'HOME is not set; nowhere to keep the roster.' } unless $c->ready;
    my $name = _clean($a{name});
    return { err => 'Give the agent a name.' } unless length $name;
    return { err => 'Agent names are letters, digits, spaces and . _ - (32 max).' }
        unless _name_ok($name);
    my $model = _clean($a{model});
    return { err => 'That model id is not usable.' }
        if length $model && $model !~ /\A[A-Za-z0-9][A-Za-z0-9._:\/-]{0,127}\z/;
    my $role = $a{role} // '';
    $role =~ s/\r\n?/\n/g;
    $role =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]//g;
    $role =~ s/\A\s+|\s+\z//g;
    return { err => 'A role is limited to 1000 bytes.' } if length $role > 1000;

    my $doc = $c->_roster_doc or return { err => 'Could not read the roster.' };
    my ($root) = $doc->findnodes('/*[local-name()="roster"]');
    my ($node) = grep { (eval { $_->getAttribute('name') } // '') eq $name }
                 $root->findnodes('*[local-name()="agent"]');
    if (!$node) {
        $node = $doc->createElement('app:agent');
        $root->appendChild($node);
    }
    $node->setAttribute(name => $name);
    for my $kv ([model => $model], [role => $role]) {
        length $kv->[1] ? $node->setAttribute($kv->[0] => $kv->[1])
                        : $node->removeAttribute($kv->[0]);
    }
    return { err => 'Could not write the roster.' }
        unless _save_doc($c, $c->_rpath, $doc);
    return { ok => 1, notice => "Saved agent $name." };
}

sub delete_agent ($c, $name) {
    return { err => 'Unknown agent.' } unless _name_ok($name);
    my $doc = -f $c->_rpath ? _load($c->_rpath) : undef;
    my ($root) = $doc ? $doc->findnodes('/*[local-name()="roster"]') : ();
    return { err => 'Unknown agent.' } unless $root;
    my @hit = grep { (eval { $_->getAttribute('name') } // '') eq $name }
              $root->findnodes('*[local-name()="agent"]');
    return { err => 'Unknown agent.' } unless @hit;
    $root->removeChild($_) for @hit;
    return { err => 'Could not write the roster.' }
        unless _save_doc($c, $c->_rpath, $doc);
    return { ok => 1, notice => "Removed agent $name." };
}

sub _new_aid ($c) {
    my $doc = -f $c->_apath ? _load($c->_apath) : undef;
    my %taken;
    if ($doc) {
        my ($root) = $doc->findnodes('/*[local-name()="approvals"]');
        if ($root) {
            $taken{ eval { $_->getAttribute('id') } // '' } = 1
                for $root->findnodes('*[local-name()="approval"]');
        }
    }
    for (1 .. 20) {
        my $id = sprintf('%08x%04x', time, int rand 0x10000);
        return $id unless $taken{$id};
    }
    return sprintf('%08x%04x', time, $$ & 0xffff);
}

sub approvals ($c, $state = 'pending') {
    my $doc = -f $c->_apath ? _load($c->_apath) : undef;
    return [] unless $doc;
    my ($root) = $doc->findnodes('/*[local-name()="approvals"]') or return [];
    my @out;
    for my $n ($root->findnodes('*[local-name()="approval"]')) {
        my %a = (
            id      => eval { $n->getAttribute('id') } // '',
            tool    => eval { $n->getAttribute('tool') } // '',
            target  => eval { $n->getAttribute('target') } // '',
            state   => eval { $n->getAttribute('state') } // 'pending',
            time    => 0 + (eval { $n->getAttribute('time') } // 0),
            summary => $n->textContent // '',
            session => eval { $n->getAttribute('session') } // '',
            call    => eval { $n->getAttribute('call') } // '',
            args    => eval { $n->getAttribute('args') } // '',
            root    => eval { $n->getAttribute('root') } // '',
        );
        next unless length $a{id};
        next if defined $state && length $state && $a{state} ne $state;
        push @out, \%a;
    }
    return [ sort { $b->{time} <=> $a->{time} || $a->{id} cmp $b->{id} } @out ];
}

sub add_approval ($c, %a) {
    return { err => 'HOME is not set; nowhere to keep approvals.' } unless $c->ready;
    my $tool = _clean($a{tool});
    return { err => 'Which tool is asking?' } unless $tool =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z/;
    my $target = _clean($a{target});
    $target = substr($target, 0, 500) if length $target > 500;
    my $summary = $a{summary} // '';
    $summary =~ s/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]//g;
    $summary =~ s/\r\n?/\n/g;
    $summary = _clean($summary);
    $summary = substr($summary, 0, 2000) if length $summary > 2000;

    my $doc = -f $c->_apath ? _load($c->_apath) : undef;
    unless ($doc && (my ($r) = $doc->findnodes('/*[local-name()="approvals"]'))) {
        $doc = XML::LibXML->load_xml(string => '<app:approvals xmlns:app="' . APP_NS . '"/>');
    }
    my ($root) = $doc->findnodes('/*[local-name()="approvals"]');
    my $id = $c->_new_aid;
    my $node = $doc->createElement('app:approval');
    $node->setAttribute(id     => $id);
    $node->setAttribute(tool   => $tool);
    $node->setAttribute(target => $target);
    $node->setAttribute(state  => 'pending');
    $node->setAttribute(time   => time);
    for my $kv ([ session => $a{session} ], [ call => $a{call} ], [ root => $a{root} ]) {
        next unless defined $kv->[1] && length $kv->[1];
        $node->setAttribute($kv->[0] => _clean($kv->[1]));
    }
    if (defined $a{args} && length $a{args}) {
        my $args = $a{args} =~ /\A\s*\{/ ? $a{args} : '{}';
        require JSON::PP;
        my $dec = eval { JSON::PP->new->utf8->decode($args) };
        if (ref $dec eq 'HASH') {
            my $json = JSON::PP->new->canonical->utf8->encode($dec);
            $node->setAttribute(args => $json) if length $json <= 65536;
        }
    }
    $node->appendTextNode($summary) if length $summary;
    $root->appendChild($node);
    return { err => 'Could not write approvals.' }
        unless _save_doc($c, $c->_apath, $doc);
    return { ok => 1, id => $id, notice => "Asked for approval ($tool)." };
}

sub approval ($c, $id) {
    return undef unless defined $id && $id =~ /\A[0-9a-f]{1,16}\z/;
    my ($a) = grep { $_->{id} eq $id } @{ $c->approvals(undef) };
    return $a;
}

sub resolve_approval ($c, $id, $state) {
    $state = lc($state // '');
    return { err => 'Approve or deny.' } unless $state =~ /\A(?:approved|denied)\z/;
    return { err => 'Unknown approval.' }
        unless defined $id && $id =~ /\A[0-9a-f]{1,16}\z/;
    my $doc = -f $c->_apath ? _load($c->_apath) : undef;
    my ($root) = $doc ? $doc->findnodes('/*[local-name()="approvals"]') : ();
    return { err => 'Unknown approval.' } unless $root;
    my ($node) = grep { (eval { $_->getAttribute('id') } // '') eq $id }
                 $root->findnodes('*[local-name()="approval"]');
    return { err => 'Unknown approval.' } unless $node;
    $node->setAttribute(state => $state);
    return { err => 'Could not write approvals.' }
        unless _save_doc($c, $c->_apath, $doc);
    return { ok => 1, notice => ucfirst($state) . " $id." };
}

sub _write ($path, $data, $mode = 0644) {
    my $tmp = "$path.$$.tmp";
    open my $fh, '>:raw', $tmp or return 0;
    print {$fh} $data;
    close $fh or return 0;
    chmod $mode, $tmp;
    return rename $tmp, $path;
}

1;
