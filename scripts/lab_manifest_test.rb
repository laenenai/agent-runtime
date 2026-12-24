#!/usr/bin/env ruby
# Structural guards for the offline lab manifests. Only the Namespace may be
# cluster-scoped; artifact-copy init containers never need privilege.
require "yaml"

rendered_path, manifest_dir = ARGV
abort "usage: lab_manifest_test.rb RENDERED MANIFEST_DIR" unless manifest_dir

errors = []
namespaced_kinds = %w[ConfigMap DaemonSet Job Service StatefulSet].freeze

audit_namespaces = lambda do |objects, source|
  objects.each do |object|
    kind = object["kind"]
    metadata = object["metadata"] || {}
    label = "#{source}: #{kind}/#{metadata["name"]}"
    if kind == "Namespace"
      errors << "#{label} must name sandboxd-lab" unless metadata["name"] == "sandboxd-lab"
    elsif !namespaced_kinds.include?(kind)
      errors << "#{label} is not an approved namespaced object"
    elsif metadata["namespace"] != "sandboxd-lab"
      errors << "#{label} has namespace #{metadata["namespace"].inspect}, want sandboxd-lab in the raw and rendered forms"
    end
  end
end

load_documents = lambda do |path|
  YAML.load_stream(File.read(path)).compact.select { |object| object.is_a?(Hash) && object["kind"] }
end

rendered = load_documents.call(rendered_path)
audit_namespaces.call(rendered, "rendered")

kustomization = YAML.load_file(File.join(manifest_dir, "kustomization.yaml"))
Array(kustomization["resources"]).each do |resource|
  path = File.join(manifest_dir, resource)
  unless File.file?(path)
    errors << "kustomization resource #{resource} is not a raw YAML file"
    next
  end
  audit_namespaces.call(load_documents.call(path), resource)
end

pod_spec = lambda do |object|
  object.dig("spec", "template", "spec") || {}
end

rendered.each do |object|
  Array(pod_spec.call(object)["initContainers"]).each do |container|
    label = "#{object["kind"]}/#{object.dig("metadata", "name")} initContainer/#{container["name"]}"
    security = container["securityContext"] || {}
    errors << "#{label} is privileged" if security["privileged"]
    unless security["runAsNonRoot"] == true || security["runAsUser"].is_a?(Integer)
      errors << "#{label} needs runAsNonRoot or the exact hostPath uid"
    end
    errors << "#{label} allows privilege escalation" unless security["allowPrivilegeEscalation"] == false
    capabilities = security["capabilities"] || {}
    errors << "#{label} does not drop ALL capabilities" unless Array(capabilities["drop"]).include?("ALL")
    errors << "#{label} adds capabilities to a file-copy step" unless Array(capabilities["add"]).empty?
    errors << "#{label} root filesystem is writable" unless security["readOnlyRootFilesystem"] == true
  end
end

rendered.each do |object|
  spec = pod_spec.call(object)
  %w[initContainers containers].each do |group|
    Array(spec[group]).each do |container|
      image = container["image"].to_s
      unless image.match?(/@sha256:[0-9a-f]{64}\z/)
        errors << "#{object["kind"]}/#{object.dig("metadata", "name")} #{group}/#{container["name"]} image is not digest-pinned: #{image.inspect}"
      end
    end
  end
end

unless errors.empty?
  warn errors.join("\n")
  exit 1
end
