# frozen_string_literal: true

require 'minitest/autorun'
require_relative '../lib/charon'

class WordsTest < Minitest::Test
  def test_a_wake_ends_a_wait
    word = Charon::Word.new((2**32) - 1)
    assert_equal (2**32) - 1, word.add(3)
    assert_equal 2, word.value
    Charon::Engine.open(quirks: [:pool_may_wait]) do |engine|
      error = assert_raises(Charon::Error) { engine.wait_word(word, 7).value }
      assert_equal :would_block, error.kind
      assert_equal 0, engine.wake_word(word, 5).value
      wait = engine.wait_word(word, 2)
      # The wait begins at some time.
      nil while engine.wake_word(word).value.zero?
      assert_nil wait.value
    end
    word.value = 9
    assert_equal 9, word.value
  end

  def test_other_systems_have_no_named_pipes
    skip if Gem.win_platform?
    Charon::Engine.open do |engine|
      error = assert_raises(Charon::Error) { engine.pipe_server('\\\\.\\pipe\\charon-ruby', :read) }
      assert_equal :unsupported, error.kind
    end
  end
end
