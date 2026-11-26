package Amin::AI::Music::Element;
use v5.38;
use warnings;
use utf8;
use experimental 'signatures';
use parent 'Amin::AXA::UI::Element';

use constant APP_NS => 'urn:projectamin:app:ai';
sub app_ns     ($self) { APP_NS }
sub app_prefix ($self) { 'app' }

1;
