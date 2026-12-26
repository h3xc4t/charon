# frozen_string_literal: true

# Builds the native module as the gem is installed, which takes Rust and libclang.

require 'tmpdir'

Dir.mktmpdir do |target|
  ENV['CARGO_TARGET_DIR'] = target
  load File.join(__dir__, 'build.rb')
end
# RubyGems runs make, but `build.rb` has put the module in its place.
File.write('Makefile', "all clean install:\n\t@:\n")
