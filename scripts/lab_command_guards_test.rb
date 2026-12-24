#!/usr/bin/env ruby
# Every external cluster/build command needs its own bound. Parse continuations
# and pipelines so a lab_run elsewhere on the line cannot excuse another step.
errors = []

ARGV.each do |path|
  logical_lines = []
  buffer = +""
  File.foreach(path).with_index(1) do |line, number|
    next if buffer.empty? && line.lstrip.start_with?("#")

    stripped = line.strip
    if stripped.end_with?("\\")
      buffer << stripped.delete_suffix("\\") << " "
      buffer << " # source line #{number} " if buffer.empty?
      next
    end
    logical_lines << [number, buffer + stripped]
    buffer = +""
  end
  logical_lines << [$., buffer] unless buffer.empty?

  logical_lines.each do |number, command|
    command.split(/\|\||\||&&|;/).each do |segment|
      normalized = segment.strip
      next if normalized.empty?
      next if normalized.start_with?("kube=(", "buildx=(", "for tool in ")
      next unless normalized.match?(/\$\{(?:kube|buildx)\[@\]\}|\b(?:kubectl|docker)\b/)

      bounded = normalized.match?(/\blab_run\s+\S+/) || normalized.match?(/--(?:request-timeout|timeout)=/)
      errors << "#{path}:#{number}: unbounded or partially bounded command: #{normalized}" unless bounded
    end
  end
end

unless errors.empty?
  warn errors.join("\n")
  exit 1
end
