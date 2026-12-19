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
  require "json"

  # Merged cargo-dist manifests can omit the path on the artifact record.
  # Use the exact file the global job will upload.
  manifest = JSON.parse(File.read(ARGV.fetch(0)))
  files = manifest.fetch("upload_files").select { |file| File.basename(file) == "cageforge-cli.rb" }
  abort "Expected one cageforge-cli.rb in upload_files, got #{files.length}" unless files.one?

  path = files.first
  formula = HomebrewManual.add_to(File.read(path))
  File.write(path, formula)
  puts path
end
