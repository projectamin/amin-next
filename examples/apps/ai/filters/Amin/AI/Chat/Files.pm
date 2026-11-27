package Amin::AI::Chat::Files;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Amin::AI::App::Workspace;

# <app:files session= dir= file=/> — the right pane's read-only window on the
# chat's workspace: the declared project, or the chat's own scratch folder until
# one is declared.  The listing is the jail's top level; a directory opens into
# itself, a file shows its text.  Both URLs are GETs, and every path goes back
# through the jail's confinement, so a crafted link cannot read outside it.

sub render ($self, $a) {
    my $session = $a->{session} // '';
    my $file    = $a->{file}    // '';
    my $dir     = $a->{dir}     // '';

    my $href = sub (%q) {
        my @p = ('tab=chat');
        push @p, 'session=' . _u($session) if length $session;
        push @p, 'dir='  . _u($q{dir})  if length($q{dir}  // '');
        push @p, 'file=' . _u($q{file}) if length($q{file} // '');
        return '/?' . join '&', @p;
    };

    $self->_ui_start('section', id => 'files', title => 'Files');
    my $ws = Amin::AI::App::Workspace->open($session);
    if (!$ws || !$ws->{tools}) {
        $self->_label($ws && length $ws->{err} ? $ws->{err} : 'No project is open.');
        $self->_ui_end('section');
        return;
    }
    my $jail = $ws->{tools};
    $self->_ui_start('hstack');
    $self->_badge($ws->{kind} eq 'project' ? '◆' : '◇');
    $self->_label($ws->{name});
    $self->_label(_short_path($ws->{path}));
    $self->_ui_end('hstack');

    if (length $file) {
        my $r = $jail->run(name => 'read', args => { path => $file, limit => 500 });
        $self->_ui_start('hstack');
        $self->_badge('doc');
        $self->_label(_short_path($file));
        $self->_link('close', $href->(dir => _parent($dir)));
        $self->_ui_end('hstack');
        if ($r->{ok}) {
            $self->_ui_start('output');
            $self->_ui_text($r->{text} // '');
            $self->_ui_end('output');
        }
        else {
            $self->_label($r->{text} // 'Could not read it.');
        }
        $self->_ui_end('section');
        return;
    }

    my $b = $jail->browse(length $dir ? $dir : '.');
    if (!$b->{ok}) {
        $self->_label($b->{err} // 'Could not list the workspace.');
        $self->_ui_end('section');
        return;
    }
    my $cur     = $b->{dir} // '';
    my @entries = @{ $b->{entries} // [] };
    if (length $cur) {
        $self->_ui_start('hstack');
        $self->_badge('…');
        $self->_link('up', $href->(dir => _parent($cur)));
        $self->_label($cur);
        $self->_ui_end('hstack');
    }
    for my $e (@entries) {
        $self->_ui_start('hstack');
        if ($e->{dir}) {
            $self->_badge('/');
            $self->_link($e->{name}, $href->(dir => $e->{rel}));
        }
        else {
            $self->_link($e->{name}, $href->(file => $e->{rel}));
            $self->_label(_bytes($e->{size}));
        }
        $self->_ui_end('hstack');
    }
    $self->_label('(empty)') unless @entries;
    $self->_ui_end('section');
    return;
}

sub _u ($s) {
    $s //= '';
    $s =~ s/([^A-Za-z0-9._~-])/sprintf('%%%02X', ord $1)/ge;
    return $s;
}

sub _parent ($rel) {
    return '' unless defined $rel && length $rel;
    $rel =~ s{/+$}{};
    return '' unless $rel =~ s{/[^/]+$}{};
    return $rel;
}

sub _short_path ($p) {
    return $p if length $p <= 30;
    return '…/' . (split m{/}, $p)[-1];
}

sub _bytes ($n) {
    $n //= 0;
    return $n < 1024 ? "${n} B"
         : $n < 1048576 ? sprintf('%.1f KB', $n / 1024)
         : sprintf('%.1f MB', $n / 1048576);
}

1;
