package Amin::AI::App::Page;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AXA::UI::Base';
use Amin::AI::App::Store;

# The page filter: the app's one static (element-less) filter, at `middle`.
# Every event that is not its own <app:request>, <app:action> or <app:result> is
# forwarded unchanged.  A request becomes the page skeleton: ui: layout plus app:
# elements the machine spec declares, which the gate downstream expands.  The
# only elements that can run are the ones the spec names — so a music-only host
# paints the bench and a full host paints the workspace, from one page filter.

use constant APP_NS => 'urn:projectamin:app:ai';
sub app_ns     ($self) { APP_NS }
sub app_prefix ($self) { 'app' }

sub start_element ($self, $e) {
    if (($e->{NamespaceURI} // '') eq APP_NS) {
        my $ln = $e->{LocalName} // '';
        if ($ln =~ /\A(?:request|action|result)\z/) {
            $self->{_swallow} = 1;
            my %a = map { (($_->{LocalName} // $_->{Name} // '') => ($_->{Value} // '')) }
                    values %{ $e->{Attributes} // {} };
            $self->{_csrf} = $a{csrf} // $self->{_csrf} // '';
            if    ($ln eq 'result')  { $self->{_result} = \%a }
            elsif ($ln eq 'action')  { $self->_action(\%a) }
            else                     { $self->_route(\%a) }
            return;
        }
    }
    return $self->SUPER::start_element($e);
}

sub end_element ($self, $e) {
    if ($self->{_swallow}) { $self->{_swallow}--; return }
    return $self->SUPER::end_element($e);
}

sub characters ($self, $c) {
    return if $self->{_swallow};
    return $self->SUPER::characters($c);
}

sub _tab ($self, $want) {
    my $tab = defined $want && length $want ? $want : '';
    $tab = $tab eq 'music' ? 'music' : 'chat';
    return Amin::AI::App::Store->profile eq 'music' ? 'music' : $tab;
}

sub _route ($self, $a) {
    my $r = delete $self->{_result} // {};
    my ($notice, $err);
    if (%$r) { $r->{ok} ? ($notice = $r->{notice}) : ($err = $r->{err} // 'Action failed.') }
    my $panel = length($r->{panel} // '') ? $r->{panel} : ($a->{panel} // '');
    my %draft = map { $_ => ($a->{$_} // '') }
        qw(style prompt lyrics duration instrumental provider model text agent session tab dir file);
    $draft{session} = $r->{session} // $a->{session} // '';
    # reuse: a take's inputs go back into the bench form (and its model if known)
    if (length($a->{take} // '') && (my $t = Amin::AI::App::Store->take($a->{take}))) {
        @draft{qw(style prompt lyrics)} = @$t{qw(style prompt lyrics)};
        $draft{model} = $t->{model} // '';
        $draft{tab}   = 'music';
    }
    $self->_page($notice, $err, $panel eq 'settings' ? 'settings' : '', \%draft);
    return;
}

# A turn is painted, not awaited: the page goes out at once with a live lane
# whose app element paints progress into it as swaps while the hop runs.
sub _action ($self, $a) {
    my $op = $a->{op} // '';
    if ($op eq 'music.make') {
        $self->_page(undef, undef, '',
            { map { $_ => ($a->{$_} // '') } qw(style prompt lyrics duration instrumental model) },
            $a, 'music');
    }
    elsif ($op eq 'chat.send') {
        $self->_page(undef, undef, '',
            { map { $_ => ($a->{$_} // '') } qw(text model agent session) },
            $a, 'chat');
    }
    else {
        $self->_page(undef, "Unknown action '$op'.", '', {});
    }
    return;
}

sub _page ($self, $notice, $err, $panel, $draft, $live = undef, $want = undef) {
    my $profile = Amin::AI::App::Store->profile;
    my $tab     = $self->_tab($live ? $want : ($draft->{tab} // $want));
    my %ctx     = ( csrf => $self->_csrf );
    my $sid     = $draft->{session} // '';
    $sid = Amin::AI::App::Store->current_id unless length $sid;

    $self->_ui_start('app', title => ($profile eq 'music' ? 'music' : 'ai'), theme => 'soft-studio');
    $self->_app('header', tab => $tab);
    $self->_ui_start('scene');

    if ($tab eq 'music') {
        $self->_ui_start('column');
        $self->_flash($notice, $err);
        $self->_app('settings', %ctx, provider => ($draft->{provider} // '')) if $panel eq 'settings';
        $self->_app('composer', %ctx,
            map { $_ => ($draft->{$_} // '') } qw(style prompt lyrics duration model));
        $self->_ui_start('vstack', id => 'live-lane');
        $self->_app('make', %ctx,
            map { $_ => ($live->{$_} // '') } qw(style prompt lyrics duration instrumental model)) if $live;
        $self->_ui_end('vstack');
        $self->_app('library');
        $self->_ui_end('column');
    }
    else {
        $self->_ui_start('hstack');
        $self->_ui_start('column');
        $self->_app('rail', %ctx, session => $sid);
        $self->_ui_end('column');
        $self->_ui_start('column');
        $self->_flash($notice, $err);
        $self->_app('settings', %ctx, provider => ($draft->{provider} // '')) if $panel eq 'settings';
        $self->_app('transcript', %ctx, session => $sid);
        $self->_ui_start('vstack', id => 'activity-lane');
        $self->_app('chat', %ctx,
            map { $_ => ($live->{$_} // '') } qw(text model agent session)) if $live;
        $self->_ui_end('vstack');
        $self->_app('prompt', %ctx, session => $sid,
            map { $_ => ($draft->{$_} // '') } qw(text model agent));
        $self->_ui_end('column');
        $self->_ui_start('column');
        $self->_app('files', %ctx, session => $sid,
            map { $_ => ($draft->{$_} // '') } qw(dir file));
        $self->_app('activity', %ctx);
        $self->_app('team', %ctx);
        $self->_ui_end('column');
        $self->_ui_end('hstack');
    }

    $self->_ui_end('scene');
    $self->_ui_end('app');
    return;
}

1;
