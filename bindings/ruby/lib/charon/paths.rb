# frozen_string_literal: true

module Charon
  # What the system told about a file. What it did not tell is nil.
  Metadata = Data.define(:kind, :permissions, :size, :links, :inode, :modified) do
    def self.from(described)
      kind, permissions, size, links, inode, modified = described
      seconds, nanoseconds = modified
      new(kind: kind&.tr(' ', '_')&.to_sym, permissions: permissions, size: size, links: links,
          inode: inode, modified: seconds && Time.at(seconds, nanoseconds || 0, :nsec))
    end
  end

  # The operations of an engine on paths. A path is a string, a Pathname, or `directory.at('name')`
  # for one that starts at an open directory.
  class Engine
    # Opens a file and waits for that. The modes are :read, :write, :create, :truncate, :exclusive,
    # :direct, :sequential, :random, :same_file_system, :no_magic_links, :no_symlinks, :beneath and
    # :in_root. With a block, yields the file, closes it whatever happens, and returns what the block
    # does.
    def open(path, *modes)
      flags = Numbers.flags(Numbers::OPEN, modes.empty? ? [:read] : modes)
      return opened(path, flags) unless block_given?

      file = nil #: File?
      begin
        # Thread#kill may end the wait, but not come between it and the assignment.
        yield(Thread.handle_interrupt(Object => :on_blocking) { file = opened(path, flags) })
      ensure
        file&.close
      end
    end

    # Creates a pipe, which is the value. If the operation is canceled, no end stays open.
    def pipe
      run('pipe', [0, '']) do |reader, _, writer|
        Pipe.new(reader: File.new(self, Integer(reader)), writer: File.new(self, writer))
      end
    end

    # Reads the metadata of a file, or of a symbolic link itself.
    def metadata(path, follow: true)
      run('stat', place(path), numbers: [0, 0, follow ? 0 : 1]) do |_, _, described|
        Metadata.from(described)
      end
    end

    def create_directory(path)
      run('create_directory', place(path))
    end

    # Removes a file, or a symbolic link itself.
    def remove_file(path)
      run('remove_file', place(path))
    end

    # Removes an empty directory.
    def remove_directory(path)
      run('remove_directory', place(path))
    end

    # Renames a file or directory. It replaces a file that has the new name.
    def rename(from, to)
      run('rename', place(from), place(to))
    end

    # Creates a symbolic link that says `target`.
    def symlink(target, path)
      run('symlink', place(path), [0, target.to_s])
    end

    # Gives a file another name.
    def link(from, to, follow: true)
      run('link', place(from), place(to), numbers: [0, 0, follow ? 0 : 1])
    end

    # Reads an extended attribute of up to `size` bytes.
    def attribute(path, name, size)
      attribute_of([0, path.to_s], name, size)
    end

    # Writes an extended attribute. The mode is :set, :create or :replace.
    def set_attribute(path, name, value, mode: :set)
      set_attribute_of([0, path.to_s], name, value, mode)
    end

    # @api private
    def attribute_of(owner, name, size)
      raise Error, :invalid_input if size.negative?

      run('get_attribute', owner, [0, name], numbers: [0, size, 0]) { |_, _, data| data || ''.b }
    end

    # @api private
    def set_attribute_of(owner, name, value, mode)
      flags = Numbers.of(Numbers::ATTRIBUTE, mode)
      run('set_attribute', owner, [0, name], numbers: [0, 0, flags], data: value)
    end

    # Starts the operation with the C function's name. The block makes its value.
    # @api private
    def run(name, first, second = [0, ''], numbers: [0, 0, 0], data: '', &result)
      start(result || ->(*) {}) { |native, tag| native.file(name, first, second, numbers, data, tag) }
    end

    private

    def opened(path, flags)
      opening = run('open', place(path), numbers: [0, 0, flags]) do |number, *|
        File.new(self, Integer(number))
      end
      opening.value
    end

    def place(path)
      case path
      when At then [path.directory.number, path.path.to_s]
      else [0, path.to_s]
      end
    end
  end
end
