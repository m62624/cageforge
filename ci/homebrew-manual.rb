# SPDX-License-Identifier: Apache-2.0
# frozen_string_literal: true

# cargo-dist generates the archive URLs, checksums and architecture dispatch.
# Generate the target-specific manual only after Homebrew installs its binary.
module HomebrewManual
  INSTALL = [
    "    man1.mkpath",
    '    (man1/"cageforge-cli.1").write Utils.safe_popen_read(bin/"cageforge-cli", "manual", "--format", "man")',
  ].join("\n")
  ANCHOR = "    install_binary_aliases!\n"

  def self.add_to(formula)
    unless formula.lines.count(ANCHOR) == 1 && !formula.include?("cageforge-cli.1")
      abort "Unexpected cargo-dist Homebrew install block"
    end

    formula.sub(ANCHOR) { "#{ANCHOR}#{INSTALL}\n" }
  end
end

if $PROGRAM_NAME == __FILE__
  path = ARGV.fetch(0)
  formula = HomebrewManual.add_to(File.read(path))
  File.write(path, formula)
end
