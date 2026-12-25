# frozen_string_literal: true

# Builds the native module and puts it where `lib/charon.rb` finds it.

require 'fileutils'
require 'rbconfig'

root = __dir__
system({ 'RUBY' => RbConfig.ruby }, 'cargo', 'build', '--release', chdir: root, exception: true)
target = ENV.fetch('CARGO_TARGET_DIR', File.join(root, 'target'))
built = Dir[File.join(target, 'release', 'libcharon_ruby.{dylib,so}')].fetch(0)
# A copy over a loaded or signed library can leave a broken one, so the old one goes first.
native = File.join(root, 'lib', 'charon', "native.#{RbConfig::CONFIG.fetch('DLEXT')}")
FileUtils.rm_f(native)
FileUtils.cp(built, native)
