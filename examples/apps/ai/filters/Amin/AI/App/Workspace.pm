package Amin::AI::App::Workspace;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use File::Spec ();
use File::Path qw(make_path);
use Amin::AI::App::Store;
use Amin::AI::Tools;

# Which directory a chat may touch.  A declared project wins; otherwise the
# chat gets its own scratch folder under the system temp dir, created the
# first time it needs one.  Either way the path is explicit and the tools are
# bound to it — nothing is read from the environment.
sub peek ($class, $sid) { $class->_open($sid, 0) }
sub open ($class, $sid) { $class->_open($sid, 1) }

sub _open ($class, $sid, $create) {
    my $p = Amin::AI::App::Store->project;
    if ($p) {
        my $tools = Amin::AI::Tools->at($p->{path});
        return {
            kind  => 'project',
            name  => $p->{name},
            path  => $p->{path},
            tools => $tools,
            err   => $tools ? '' : 'The project at ' . $p->{path} . ' is missing.',
        };
    }
    return undef unless defined $sid && $sid =~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/;
    my $dir = $class->scratch($sid);
    make_path($dir, { mode => 0700 }) if $create && !-d $dir;
    my $tools = Amin::AI::Tools->at($dir);
    return {
        kind  => 'scratch',
        name  => 'Scratch',
        path  => $dir,
        tools => $tools,
        err   => $tools || !$create ? '' : "The scratch folder $dir could not be opened.",
    };
}

sub scratch ($class, $sid) {
    return File::Spec->tmpdir . '/amin-ai-' . $sid;
}

1;
