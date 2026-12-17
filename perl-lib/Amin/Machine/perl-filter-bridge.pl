#!/usr/bin/env perl
# Line-delimited JSON SAX relay for one Perl Amin filter class, driven by
# rust/crates/amin-machine/src/perl_bridge.rs.  The Rust machine stays the
# default; this process exists only for filter classes explicitly registered
# through Registry::register_perl_bridge.
use strict;
use warnings;
use utf8;
use FindBin qw($Bin);
use lib "$Bin/../..", "$Bin/../../../local/lib/perl5";
use Amin::Machine::Dispatcher ();
use JSON::PP ();

our $JSON = JSON::PP->new->utf8->canonical;

sub emit_json {
    my ($hash) = @_;
    print STDOUT $JSON->encode($hash), "\n";
    return;
}

sub wire_elem {
    my ($msg) = @_;
    my $prefix = $msg->{prefix} // '';
    my $local  = $msg->{local}  // '';
    my $qname  = $msg->{qname}  // '';
    $qname = length($prefix) ? "$prefix:$local" : $local unless length $qname;
    my %attrs;
    for my $a (@{ $msg->{atts} // [] }) {
        next unless ref($a) eq 'ARRAY';
        my ($ap, $al, $au, $aq, $av) = @$a;
        $ap //= ''; $al //= ''; $au //= ''; $av //= '';
        $aq = length($ap) ? "$ap:$al" : $al unless defined $aq && length $aq;
        my $key = length($au) ? "{$au}$al" : "{}" . $al;
        $attrs{$key} = {
            Name         => $aq,
            LocalName    => $al,
            Prefix       => $ap,
            NamespaceURI => $au,
            Value        => $av,
        };
    }
    return {
        NamespaceURI => $msg->{uri} // '',
        LocalName    => $local,
        Name         => $qname,
        Prefix       => $prefix,
        Attributes   => \%attrs,
    };
}

package PerlFilterBridge::Log;

sub new {
    my ($class) = @_;
    return bless { errors => 0, warns => 0, halted => 0 }, $class;
}

sub _emit {
    my ($self, $level, $msg) = @_;
    main::emit_json({ log => $level, msg => defined $msg ? "$msg" : '' });
    return $self;
}

sub info    { my ($self, $msg) = @_; return $self->_emit('info', $msg); }
sub success { my ($self, $msg) = @_; return $self->_emit('success', $msg); }
sub warn {
    my ($self, $msg) = @_;
    $self->{warns}++;
    return $self->_emit('warn', $msg);
}
sub error {
    my ($self, $msg) = @_;
    $self->{errors}++;
    return $self->_emit('error', $msg);
}
sub halt {
    my ($self, $reason) = @_;
    $self->{halted} = 1;
    $self->{halt_reason} = $reason if defined $reason && length $reason;
    return $self->_emit('halt', $reason);
}
sub halted       { return $_[0]{halted} // 0; }
sub halt_reason  { return $_[0]{halt_reason}; }
sub error_count  { return $_[0]{errors} // 0; }
sub warn_count   { return $_[0]{warns}  // 0; }

package PerlFilterBridge::Sink;

sub new {
    my ($class) = @_;
    return bless {}, $class;
}

sub start_document {
    main::emit_json({ event => 'start_document' });
    return;
}

sub end_document {
    main::emit_json({ event => 'end_document' });
    return;
}

sub start_element {
    my ($self, $el) = @_;
    $el ||= {};
    my $prefix = $el->{Prefix} // '';
    my $local  = $el->{LocalName} // $el->{Name} // '';
    my $qname  = $el->{Name} // '';
    $qname = length($prefix) ? "$prefix:$local" : $local unless length $qname;
    my $attrs = $el->{Attributes} || {};
    my @out;
    for my $key (sort keys %$attrs) {
        my $a = $attrs->{$key};
        next unless ref($a) eq 'HASH';
        my $ap = $a->{Prefix} // '';
        my $al = $a->{LocalName} // $a->{Name} // '';
        my $aq = $a->{Name} // '';
        $aq = length($ap) ? "$ap:$al" : $al unless length $aq;
        push @out, [ $ap, $al, ($a->{NamespaceURI} // ''), $aq, ($a->{Value} // '') ];
    }
    main::emit_json({
        event  => 'start_element',
        uri    => $el->{NamespaceURI} // '',
        local  => $local,
        qname  => $qname,
        prefix => $prefix,
        atts   => \@out,
    });
    return;
}

sub end_element {
    my ($self, $el) = @_;
    $el ||= {};
    my $prefix = $el->{Prefix} // '';
    my $local  = $el->{LocalName} // $el->{Name} // '';
    my $qname  = $el->{Name} // '';
    $qname = length($prefix) ? "$prefix:$local" : $local unless length $qname;
    main::emit_json({
        event  => 'end_element',
        uri    => $el->{NamespaceURI} // '',
        local  => $local,
        qname  => $qname,
        prefix => $prefix,
    });
    return;
}

sub characters {
    my ($self, $data) = @_;
    my $text = ref($data) eq 'HASH' ? ($data->{Data} // '') : (defined $data ? "$data" : '');
    main::emit_json({ event => 'characters', data => $text });
    return;
}

sub ignorable_whitespace {
    my ($self, $data) = @_;
    my $text = ref($data) eq 'HASH' ? ($data->{Data} // '') : (defined $data ? "$data" : '');
    main::emit_json({ event => 'ignorable_whitespace', data => $text });
    return;
}

sub start_prefix_mapping {
    my ($self, $mapping) = @_;
    $mapping ||= {};
    main::emit_json({
        event  => 'start_prefix_mapping',
        prefix => $mapping->{Prefix} // '',
        uri    => $mapping->{NamespaceURI} // '',
    });
    return;
}

sub end_prefix_mapping {
    my ($self, $mapping) = @_;
    $mapping ||= {};
    main::emit_json({
        event  => 'end_prefix_mapping',
        prefix => $mapping->{Prefix} // '',
    });
    return;
}

package main;

binmode STDIN,  ':raw';
binmode STDOUT, ':raw';
$| = 1;

sub init_error {
    my ($msg) = @_;
    $msg =~ s/\s+\z//;
    emit_json({ error => $msg });
    return;
}

my $init_line = <STDIN>;
if (!defined $init_line) {
    exit 0;
}
chomp $init_line;
my $init = eval { $JSON->decode($init_line) };
if ($@ || ref($init) ne 'HASH') {
    init_error('invalid init message: ' . ($@ || 'not an object'));
    exit 0;
}

my $class = $init->{class} // '';
if ($class !~ /\A[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*\z/) {
    init_error("invalid Perl class name '$class'");
    exit 0;
}

(my $file = "$class.pm") =~ s{::}{/}g;
my $loaded = eval { require $file; 1 };
if (!$loaded) {
    init_error("cannot load $class: $@");
    exit 0;
}

my $sink  = PerlFilterBridge::Sink->new;
my $log   = PerlFilterBridge::Log->new;
my %cfg   = %{ $init->{cfg} || {} };
my $grant = $init->{grant};
my $scope = $init->{scope};
my $token = $init->{zcap_token};
$cfg{grant} = $grant if defined $grant && length $grant && $class->can('grant');
$cfg{scope} = $scope if ref($scope) eq 'HASH' && $class->can('scope');
$cfg{request_token} = $token if defined $token && length $token && $class->can('request_token');

my $filter = eval {
    $class->new(
        Handler => $sink,
        Log     => $log,
        Mode    => $init->{mode} // 'render',
        Name    => $init->{name},
        Element => $init->{element},
        Render  => undef,
        Proxy   => undef,
        %cfg,
    );
};
if (!$filter || $@) {
    init_error("cannot construct $class: " . ($@ || 'new returned false'));
    exit 0;
}
$filter->name($init->{name})       if defined $init->{name}    && $filter->can('name');
$filter->element($init->{element}) if defined $init->{element} && $filter->can('element');

emit_json({ ready => JSON::PP::true });

while (defined(my $line = <STDIN>)) {
    chomp $line;
    next if $line =~ /\A\s*\z/;
    my $msg = eval { $JSON->decode($line) };
    if ($@ || ref($msg) ne 'HASH') {
        emit_json({ error => 'invalid message: ' . ($@ || 'not an object') });
        emit_json({ done => JSON::PP::true });
        next;
    }
    my $cmd = $msg->{cmd} // '';
    last if $cmd eq 'quit';
    if ($cmd ne 'event') {
        emit_json({ error => "unknown command '$cmd'" });
        emit_json({ done => JSON::PP::true });
        next;
    }
    my $event = $msg->{event} // '';
    my $ok = eval {
        if ($event eq 'start_document') {
            $filter->start_document();
        } elsif ($event eq 'end_document') {
            $filter->end_document();
        } elsif ($event eq 'start_element') {
            $filter->start_element(wire_elem($msg));
        } elsif ($event eq 'end_element') {
            $filter->end_element(wire_elem($msg));
        } elsif ($event eq 'characters') {
            $filter->characters({ Data => $msg->{data} // '' });
        } elsif ($event eq 'ignorable_whitespace') {
            $filter->ignorable_whitespace({ Data => $msg->{data} // '' });
        } elsif ($event eq 'start_prefix_mapping') {
            $filter->start_prefix_mapping({
                Prefix       => $msg->{prefix} // '',
                NamespaceURI => $msg->{uri} // '',
            });
        } elsif ($event eq 'end_prefix_mapping') {
            $filter->end_prefix_mapping({ Prefix => $msg->{prefix} // '' });
        } else {
            die "unknown event '$event'\n";
        }
        1;
    };
    if (!$ok) {
        my $err = $@ || 'unknown filter failure';
        $err =~ s/\s+\z//;
        emit_json({ error => "$err" });
    }
    emit_json({ done => JSON::PP::true });
}

exit 0;
