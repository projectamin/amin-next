package Amin::AI::Chat::Chat;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AI::Chat::Element';
use Time::HiRes ();
use Amin::AI::Chat::Run;

# <app:chat text= model= agent= session= csrf=/> — one turn, painted while it
# runs.  The page places this inside the activity lane: the user's message and
# a waiting assistant card go out first, each streamed delta is a ui:swap that
# appends markdown to the card, and the finished reply replaces it.  The hop is
# a concrete profile dispatched in this process by Amin::AI::Chat::Run.
sub render ($self, $a) {
    my $text  = $a->{text} // '';
    my $who   = length($a->{agent} // '') ? $a->{agent} : 'amin';
    my $model = $a->{model} // '';

    $self->_swap('append', 'activity-lane', sub {
        $self->_ui_start('card', id => 'live-user');
        $self->_ui_start('hstack');
        $self->_badge('you');
        $self->_label('now');
        $self->_ui_end('hstack');
        $self->_text($text);
        $self->_ui_end('card');

        $self->_ui_start('card', id => 'live-card');
        $self->_ui_start('hstack');
        $self->_badge('ai');
        $self->_label(join ' · ', grep { length } $who, $model);
        $self->_ui_end('hstack');
        $self->_leaf('thought', '', id => 'live-thoughts');
        $self->_ui_start('text', id => 'live-status');
        $self->_ui_text('thinking');
        $self->_ui_end('text');
        $self->_leaf('markdown', '', id => 'live-text');
        $self->_ui_end('card');
    });

    my $t0       = Time::HiRes::time();
    my $chars    = 0;
    my $thoughts = 0;
    my $last_t   = 0;
    my $last_n   = 0;
    my $delta    = '';
    my $rt       = 0;
    my $rn       = 0;
    my $tdelta   = '';
    my $paint_status = sub {
        my $now  = Time::HiRes::time();
        my $line = Amin::AI::Chat::Run->progress_line($chars, int($now - $t0), $thoughts);
        $self->_swap('text', 'live-status', sub { $self->_text($line) });
    };
    my $res = eval {
        Amin::AI::Chat::Run->send(%$a,
            on_reasoning => sub {
                my ($d, $full) = @_;
                $tdelta .= $d;
                $thoughts = length $full;
                my $now = Time::HiRes::time();
                return if $now - $rt < 0.12 && length($full) - $rn < 48;
                $rt = $now;
                $rn = length $full;
                my $paint = $tdelta;
                $tdelta = '';
                $self->_swap('md-append', 'live-thoughts', sub { $self->_thought($paint) });
                $paint_status->();
            },
            on_text => sub {
                my ($d, $full) = @_;
                $delta .= $d;
                $chars = length $full;
                my $now = Time::HiRes::time();
                return if $now - $last_t < 0.12 && length($full) - $last_n < 48;
                $last_t = $now;
                $last_n = length $full;
                my $paint = $delta;
                $delta = '';
                $self->_swap('md-append', 'live-text', sub { $self->_leaf('markdown', $paint) });
                $paint_status->();
            },
        );
    };
    if (!$res) {
        (my $why = $@ // 'unknown error') =~ s/\s+\z//;
        $res = { err => $why };
    }

    $self->_swap('replace', 'live-card', sub {
        $self->_ui_start('card');
        $self->_ui_start('hstack');
        $self->_badge('ai');
        $self->_label(join ' · ', grep { length } ($res->{model} // $model), 'just now');
        $self->_ui_end('hstack');
        if ($res->{err}) {
            $self->_alert($res->{err});
            $self->_label('The message was kept; send another or change the model.');
        }
        else {
            $self->_thought($res->{reasoning}) if length($res->{reasoning} // '');
            $self->_tool_notes($res->{notes} // []);
            $self->_markdown($res->{text}) if length($res->{text} // '');
            $self->_tool_gates($res->{pending} // []);
        }
        $self->_ui_end('card');
    });
    return;
}

# What the model did before it answered: one line per call, the result in an
# output block (clipped — the reply is the artifact, the tool log is context).
sub _tool_notes ($self, $notes) {
    for my $n (@$notes) {
        my $name   = $n->{name}   // 'tool';
        my $target = $n->{target} // '';
        my $text   = $n->{text}   // '';
        $self->_ui_start('hstack');
        $self->_badge($name);
        $self->_label(($n->{ok} ? '' : 'failed · ') . $target);
        $self->_ui_end('hstack');
        next unless length $text;
        my @lines = split /\n/, $text, -1;
        my $clip = join "\n", @lines[0 .. ($#lines < 18 ? $#lines : 18)];
        $clip .= "\n…" if @lines > 19;
        $clip = substr($clip, 0, 1400) . '…' if length $clip > 1400;
        $self->_ui_start('output');
        $self->_ui_text($clip);
        $self->_ui_end('output');
    }
    return;
}

# A call that needs the user's word: paint the gate in place and point at the
# Approvals panel, where the two forms live.
sub _tool_gates ($self, $pending) {
    for my $p (@$pending) {
        my $name   = $p->{name}   // 'tool';
        my $target = $p->{target} // '';
        $self->_ui_start('gate',
            id    => 'approval-' . ($p->{approval} // ''),
            title => join(' · ', grep { length } $name, $target),
            state => 'pending',
            kind  => $name);
        $self->_label('Approve or deny it in the Approvals panel.');
        $self->_ui_end('gate');
    }
    return;
}

1;
