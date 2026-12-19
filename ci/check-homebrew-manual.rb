# SPDX-License-Identifier: Apache-2.0
# frozen_string_literal: true

# Run with brew ruby. Exercise the Homebrew DSL in a temporary prefix, without
# downloading a release, modifying the Cellar or linking into the user's PATH.
require "tmpdir"
require_relative "homebrew-manual"

binary = Pathname.new(ARGV.fetch(0)).realpath
formula = if ARGV[1]
  File.read(ARGV[1])
else
  <<~RUBY
    class CageforgeCli < Formula
      url "file://#{binary}"
      version "1"

      def install_binary_aliases!
      end

      def install
        bin.install "cageforge-cli"
        install_binary_aliases!
      end
    end
  RUBY
end

Dir.mktmpdir do |dir|
  root = Pathname.new(dir)
  source = root/"cageforge-cli.rb"
  source.write HomebrewManual.add_to(formula)
  load source
  package = CageforgeCli.new("cageforge-cli", source, :stable)
  package.define_singleton_method(:prefix) { |*| root/"prefix" }

  stage = root/"stage"
  stage.mkpath
  FileUtils.cp(binary, stage/"cageforge-cli")
  Dir.chdir(stage) { package.install }

  page = package.man1/"cageforge-cli.1"
  expected = Utils.safe_popen_read(binary, "manual", "--format", "man")
  abort "Installed manual differs from CLI output" unless page.read == expected
  abort "Missing section 1 heading" unless expected.start_with?(".TH CAGEFORGE-CLI 1 ")
  host = OS.mac? ? "Seatbelt" : "Bubblewrap"
  abort "Missing #{host} notes" unless expected.include?(host)

  system("man", "-M", package.man.to_s, "-w", "1", "cageforge-cli", exception: true)
end
