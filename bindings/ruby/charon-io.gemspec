# frozen_string_literal: true

# ../package.py builds this in a copy of the sources, where the paths are those of the repository.

Gem::Specification.new do |spec|
  spec.name = 'charon-io'
  spec.version = '0.1.1'
  spec.summary = 'Completion-based system calls'
  spec.description = 'Files, sockets, processes and timers through io_uring, kqueue and a pool of threads.'
  spec.authors = ['h3xc4t']
  spec.homepage = 'https://github.com/h3xc4t/charon'
  spec.licenses = %w[MIT Apache-2.0]
  spec.required_ruby_version = '>= 3.4'
  spec.files = Dir['**/*'].select { File.file?(it) }
  spec.require_paths = ['bindings/ruby/lib']
  spec.extensions = ['bindings/ruby/extconf.rb']
  spec.metadata = { 'rubygems_mfa_required' => 'true', 'source_code_uri' => spec.homepage }
end
