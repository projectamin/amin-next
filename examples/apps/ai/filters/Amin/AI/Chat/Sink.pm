package Amin::AI::Chat::Sink;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'XML::SAX::Base';

# The end of a chat dispatch: a SAX handler standing where the XML writer stands
# in `amin render`.  The reply streams as ai:stream characters — channel
# "reasoning" first when the model thinks, then "response" — handed to
# on_reasoning / on_text as they arrive.  ai:result says how the turn ended,
# and any ai:call children inside it are the tools the model asked for.

use constant AI_NS => 'http://projectamin.org/ns/ai/1';

sub new ($class, %o) {
    my $self = $class->SUPER::new();
    $self->{on_text}      = $o{on_text};
    $self->{on_reasoning} = $o{on_reasoning};
    @$self{qw(in_stream in_res res text reasoning calls _call)} =
        ('', 0, undef, '', '', [], undef);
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
    my ($ns, $ln) = ($el->{NamespaceURI} // '', $el->{LocalName} // '');
    if ($ns eq AI_NS && $ln eq 'stream') {
        my $a = _attrs($el);
        my $c = $a->{channel} // 'response';
        $self->{in_stream} = $c eq 'reasoning' ? 'reasoning' : 'response';
    }
    elsif ($ns eq AI_NS && $ln eq 'result') {
        @$self{qw(in_res res)} = (1, _attrs($el));
    }
    elsif ($ns eq AI_NS && $ln eq 'call' && $self->{in_res}) {
        my $a = _attrs($el);
        $self->{_call} = { id => $a->{id} // '', name => $a->{name} // '', args => '' };
    }
    return;
}

sub end_element ($self, $el) {
    my ($ns, $ln) = ($el->{NamespaceURI} // '', $el->{LocalName} // '');
    if ($ns eq AI_NS && $ln eq 'stream') {
        $self->{in_stream} = '';
    }
    elsif ($ns eq AI_NS && $ln eq 'call' && $self->{_call}) {
        push $self->{calls}->@*, delete $self->{_call};
    }
    elsif ($ns eq AI_NS && $ln eq 'result') {
        $self->{in_res} = 0;
    }
    return;
}

sub characters ($self, $c) {
    my $d = $c->{Data} // '';
    return unless length $d;
    if ($self->{_call}) {
        $self->{_call}{args} .= $d;
        return;
    }
    if ($self->{in_stream} eq 'reasoning') {
        $self->{reasoning} .= $d;
        $self->{on_reasoning}->($d, $self->{reasoning}) if $self->{on_reasoning};
        return;
    }
    if ($self->{in_stream} eq 'response') {
        $self->{text} .= $d;
        $self->{on_text}->($d, $self->{text}) if $self->{on_text};
    }
    return;
}

sub output ($self) { '' }

sub result ($self) {
    my $reasoning = $self->{reasoning};
    $reasoning = $self->{res}{reasoning} // '' unless length $reasoning;
    return +{ res => $self->{res}, text => $self->{text},
              reasoning => $reasoning, calls => $self->{calls} };
}

1;
