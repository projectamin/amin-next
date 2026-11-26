package Amin::AI::Chat::Element;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AXA::UI::Element';

# Shared base for the workspace's app elements.  They live in the same
# <app:> namespace as the bench's, so one bundle paints both surfaces.

sub app_ns     ($self) { 'urn:projectamin:app:ai' }
sub app_prefix ($self) { 'app' }

sub _when ($self, $t) {
    my @l = localtime($t || 0);
    return sprintf('%04d-%02d-%02d %02d:%02d', $l[5] + 1900, $l[4] + 1, @l[3, 2, 1]);
}

1;
