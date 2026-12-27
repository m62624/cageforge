# SPDX-License-Identifier: Apache-2.0
# frozen_string_literal: true

# Run with brew ruby. Use the same assertion helpers as brew test in a
# temporary prefix, without touching the Cellar or linking into PATH.
Utils::GemSetup.install_bundler_gems!(groups: ["formula_test"], setup_path: false)
require "formula_assertions"
require "tmpdir"
require_relative "homebrew-manual"

binary = Pathname.new(ARGV.fetch(0)).realpath
formula = if ARGV[1]
  File.read(ARGV[1])
else
  <<~RUBY
    class CageforgeCli < Formula
      url "file://#{binary}"
      version "#{Utils.safe_popen_read(binary, "--version").split.last}"

      BINARY_ALIASES = {
        "fixture": { "cageforge-cli": ["fixture-alias"] }
      }

      def target_triple
        "fixture"
      end

      def install_binary_aliases!
        BINARY_ALIASES.fetch(target_triple.to_sym).each do |source, names|
          names.each { |name| bin.install_symlink bin/source.to_s => name }
        end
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
  source.write(formula.include?("cageforge-cli.1") ? formula : HomebrewManual.add_to(formula))
  load source
  package = CageforgeCli.new("cageforge-cli", source, :stable)
  package.define_singleton_method(:prefix) { |*| root/"prefix" }

  stage = root/"stage"
  stage.mkpath
  FileUtils.cp(binary, stage/"cageforge-cli")
  Dir.chdir(stage) { package.install }

  # The fixture has a real alias. Preserve it when adding the manual.
  if !ARGV[1] && !File.identical?(package.bin/"fixture-alias", package.bin/"cageforge-cli")
    abort "Homebrew binary alias was lost"
  end

  package.extend(Homebrew::Assertions)
  abort "Missing Homebrew test" unless package.test_defined?
  Dir.chdir(root) { package.test }

  page = package.man1/"cageforge-cli.1"
  expected = Utils.safe_popen_read(binary, "manual", "--format", "man")
  # Homebrew reads stdout in binary mode. Compare bytes even for UTF-8 help.
  abort "Installed manual differs from CLI output" unless page.binread == expected.b
  abort "Missing section 1 heading" unless expected.start_with?(".TH CAGEFORGE-CLI 1 ")
  host = OS.mac? ? "Seatbelt" : "Bubblewrap"
  abort "Missing #{host} notes" unless expected.include?(host)

  system("man", "-M", package.man.to_s, "-w", "1", "cageforge-cli", exception: true)
end
