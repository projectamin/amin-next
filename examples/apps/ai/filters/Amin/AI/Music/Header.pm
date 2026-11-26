package Amin::AI::Music::Header;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Music::Element';
use Amin::AI::App::Store;

# <app:header tab=/> — title, provider, key state and the selected model.  The
# full workspace also gets the two-tab switch (chats / music); a music-only host
# has nothing to switch to.  Only whether a key is set is read; the key never is.
sub render ($self, $a) {
    my $p       = Amin::AI::App::Store->provider;
    my $profile = Amin::AI::App::Store->profile;
    my $tab     = $a->{tab} // '';
    $tab = 'music' if $profile eq 'music';
    $tab = 'chat'  unless $tab eq 'music';
    my $cat    = $tab eq 'music' ? Amin::AI::App::Store->catalog
                                 : Amin::AI::App::Store->chat_catalog;
    my $n      = scalar @{ $cat->{models} // [] };
    my $model  = $tab eq 'music' ? ($p->{music} // '') : ($p->{chat} // '');

    $self->_ui_start('toolbar');
    $self->_ui_start('hstack');
    if ($tab eq 'music') {
        $self->_badge('♪');
        $self->_text('music');
    }
    else {
        $self->_badge('ai');
        $self->_text('workspace');
    }
    if ($profile eq 'ai') {
        for my $t ([ chat => 'chats', '/' ], [ music => 'music', '/?tab=music' ]) {
            $self->_link($t->[1], $t->[2]);
        }
    }
    $self->_ui_end('hstack');
    $self->_ui_start('hstack');
    $self->_get_form('/settings', sub { $self->_button('API') }, tab => $tab);
    $self->_label(length $p->{id} ? $p->{id} . ($p->{key_set} ? ' · key set' : ' · no key') : 'no provider');
    $self->_label(length $model ? $model
        : $n ? ($n == 1 ? '1 model' : "$n models")
        : ($tab eq 'music' ? 'no music model' : 'no chat model'));
    $self->_ui_end('hstack');
    $self->_ui_end('toolbar');
    return;
}

1;
