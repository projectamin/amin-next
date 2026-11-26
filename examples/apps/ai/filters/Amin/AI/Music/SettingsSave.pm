package Amin::AI::Music::SettingsSave;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Music::Effect';
use Amin::AI::App::Store;
use Amin::AI::Music::Catalog;

# <app:settings-save provider= key= remove_key=/> — write provider.xml, then ask
# the machine to discover the provider's models and cache them.  The full app
# discovers both catalogs (the bench's music models and the workspace's chat
# models); a music-only host discovers only what it can use.  The key is an
# input to this element only: neither the result nor the page request carries
# it, and a discovery error is redacted before it becomes a notice.
sub apply ($self, $a) {
    my $saved = Amin::AI::App::Store->save_provider(%$a);
    return $saved if $saved->{err};

    my $key = Amin::AI::App::Store->key;
    my $p   = Amin::AI::App::Store->provider;
    my @found;
    my @failed;

    my $music = Amin::AI::Music::Catalog->refresh($p);
    if ($music->{err}) { push @failed, _redact($music->{err}, $key) }
    else               { push @found, _count($music->{count} // 0, 'music model') }

    if (Amin::AI::App::Store->profile eq 'ai') {
        my $chat = Amin::AI::Music::Catalog->refresh_chat($p);
        if ($chat->{err}) { push @failed, _redact($chat->{err}, $key) }
        else              { push @found, _count($chat->{count} // 0, 'chat model') }
    }

    return { ok => 1, notice => 'Saved provider.xml — model discovery failed: '
        . join '; ', @failed } if @failed && !@found;
    my $notice = 'Saved provider.xml. Found ' . join(' and ', @found);
    $notice .= ' (' . join('; ', @failed) . ')' if @failed;
    return { ok => 1, notice => $notice . '.' };
}

sub _count ($n, $what) {
    return $n . ' ' . $what . ($n == 1 ? '' : 's');
}

sub _redact ($s, $key) {
    $s //= '';
    $s =~ s/\Q$key\E/[key]/g if length $key;
    $s =~ s/\s+/ /g;
    return $s;
}

sub panel_on_error ($self) { 'settings' }

1;
