# frozen_string_literal: true

require 'minitest/autorun'
require 'tmpdir'
require_relative '../lib/charon'

class MemoryTest < Minitest::Test
  GRANULE = 65_536
  QUIRKS = %i[lazy_commit decommit_may_lose_granules map_may_lose_granules].freeze

  def assert_refused(&)
    assert_equal :invalid_input, assert_raises(Charon::Error, &).kind
  end

  def test_granules
    Charon::Engine.open(quirks: QUIRKS) do |engine|
      assert_refused { engine.reserve(3, 1) }
      memory = engine.reserve(GRANULE, 2)
      assert_refused { memory.write(0, 'nothing there') }
      memory.commit(0, 2).value
      assert_equal 6, memory.write(0, 'memory').value
      assert_equal "memory\0\0", memory.read(0, 8).value
      memory.advise(0, :will_need).value
      Dir.mktmpdir { |base| files(engine, memory, "#{base}/file") }
      memory.decommit(0, 2).value
      assert_refused { memory.read(0, 1) }
    end
  end

  def files(engine, memory, path)
    file = engine.open(path, :read, :write, :create)
    assert_equal 6, memory.write_file(0, 6, file, offset: 0).value
    assert_equal 6, memory.read_file(1, file, offset: 0).value
    assert_equal 'memory', memory.read(1, 6).value

    file.truncate(GRANULE).value
    mapped = engine.reserve(GRANULE, 1, files: true)
    mapped.map(file, 0, 0).value
    assert_refused { mapped.read(0, 6) }
    assert_equal 6, mapped.write_file(0, 6, file, offset: GRANULE).value
    mapped.unmap(0).value
    assert_equal 'memory', file.read(9, offset: GRANULE).value
    file.close
  end
end
