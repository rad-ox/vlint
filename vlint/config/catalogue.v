module config

import arena
import os
import strings
import time

pub enum RuleOrigin {
	code_invariant
	compiler_bug
	vlib_bug
}

// str returns the stable label for a rule origin.
pub fn (o RuleOrigin) str() string {
	return match o {
		.code_invariant { 'code_invariant' }
		.compiler_bug { 'compiler_bug' }
		.vlib_bug { 'vlib_bug' }
	}
}

pub struct PrepareDeps {
pub:
	float_guards    bool
	comptime_decls  bool
	storage_effects bool
	vlib_shadowing  bool
	struct_layouts  bool
	type_aliases    bool
	main_modules    bool
}

pub struct RuleMeta {
pub:
	id                  string
	category            string
	family              string
	impact              string
	risk                string
	contract            string
	gc_none_only        bool
	version_spec        string
	exact_version_pin   bool
	requires_lowering   bool
	prepare             PrepareDeps
	template_severity   Severity = .error
	in_minimal_template bool
	summary             string
	fix_hint            string
	origin              RuleOrigin
	upstream_issue      string
}

pub const rule_defect_suffixes = ['leak', 'alloc', 'uaf', 'oob', 'overflow', 'perf', 'bug', 'hazard',
	'unchecked', 'abi', 'conflict', 'mismatch', 'cloexec', 'nofollow']!

const rule_categories = ['build', 'ffi', 'memory']!

struct FamilyInfo {
	category string
	name     string
	contract string
}

fn describe_rule(id string, family FamilyInfo, impact string, risk string, gc_none_only bool, version_spec string, summary string, fix_hint string) RuleMeta {
	return RuleMeta{
		id:                id
		category:          family.category
		family:            family.name
		impact:            impact
		risk:              risk
		contract:          family.contract
		gc_none_only:      gc_none_only
		version_spec:      version_spec
		requires_lowering: family.category == 'memory'
		summary:           summary
		fix_hint:          fix_hint
	}
}

// Each view borrows a const fixed array for the life of the program. No slice is allocated.
struct RuleFamily {
	info FamilyInfo
	data &RuleMeta
	len  int
}

const rule_families = [
	RuleFamily{build_family, unsafe { &build_catalogue[0] }, build_catalogue.len},
	RuleFamily{build_platform_family, unsafe { &build_platform_catalogue[0] }, build_platform_catalogue.len},
	RuleFamily{build_shadow_family, unsafe { &build_shadow_catalogue[0] }, build_shadow_catalogue.len},
	RuleFamily{ffi_family, unsafe { &ffi_catalogue[0] }, ffi_catalogue.len},
	RuleFamily{ffi_numeric_family, unsafe { &ffi_numeric_catalogue[0] }, ffi_numeric_catalogue.len},
	RuleFamily{ffi_portability_family, unsafe { &ffi_portability_catalogue[0] }, ffi_portability_catalogue.len},
	RuleFamily{memory_core_family, unsafe { &memory_core_catalogue[0] }, memory_core_catalogue.len},
	RuleFamily{memory_alloc_family, unsafe { &memory_alloc_catalogue[0] }, memory_alloc_catalogue.len},
	RuleFamily{memory_lifetime_family, unsafe { &memory_lifetime_catalogue[0] }, memory_lifetime_catalogue.len},
	RuleFamily{memory_hardware_family, unsafe { &memory_hardware_catalogue[0] }, memory_hardware_catalogue.len},
	RuleFamily{memory_kernels_family, unsafe { &memory_kernels_catalogue[0] }, memory_kernels_catalogue.len},
	RuleFamily{memory_collections_family, unsafe { &memory_collections_catalogue[0] }, memory_collections_catalogue.len},
	RuleFamily{memory_tasks_family, unsafe { &memory_tasks_catalogue[0] }, memory_tasks_catalogue.len},
]!

fn (family RuleFamily) at(i int) RuleMeta {
	return unsafe { family.data[i] }
}

// rule_count returns the number of registered rules.
pub fn rule_count() int {
	mut count := 0
	for family in rule_families {
		count += family.len
	}
	return count
}

fn lookup_rule(rule_id string) ?RuleMeta {
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			meta := family.at(i)
			if meta.id == rule_id {
				return meta
			}
		}
	}
	return none
}

// is_known_rule reports whether rule_id is registered.
pub fn is_known_rule(rule_id string) bool {
	lookup_rule(rule_id) or { return false }
	return true
}

// UnknownRuleError has no payload. Its pointer methods don't dereference the
// receiver, so rule_meta can use a nil object (also safe for IError.free).
struct UnknownRuleError {}

fn (_ &UnknownRuleError) msg() string {
	return 'VL-E002: unknown rule id'
}

fn (_ &UnknownRuleError) code() int {
	return 0
}

// rule_meta returns descriptive metadata for a known rule.
pub fn rule_meta(rule_id string) !RuleMeta {
	return lookup_rule(rule_id) or { return IError(&UnknownRuleError(unsafe { nil })) }
}

// rule_category returns the registered category, or an empty string for an unknown rule.
pub fn rule_category(rule_id string) string {
	meta := lookup_rule(rule_id) or { return '' }
	return meta.category
}

// known_rule_ids returns sorted IDs. The slice is owned; its string literals are borrowed.
pub fn known_rule_ids() []string {
	mut ids := []string{cap: rule_count()}
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			ids << family.at(i).id
		}
	}
	ids.sort()
	return ids
}

// all_rule_meta returns the complete catalogue in ID order.
pub fn all_rule_meta() []RuleMeta {
	mut metas := []RuleMeta{cap: rule_count()}
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			metas << family.at(i)
		}
	}
	metas.sort(a.id < b.id)
	return metas
}

fn is_rule_id_letter(ch u8) bool {
	return ch >= `a` && ch <= `z`
}

fn is_rule_id_digit(ch u8) bool {
	return ch >= `0` && ch <= `9`
}

fn is_numeric_rule_id(id string) bool {
	if id.len < 3 || id[0] != `v` || id[1] != `l` {
		return false
	}
	for i := 2; i < id.len; i++ {
		if !is_rule_id_digit(id[i]) {
			return false
		}
	}
	return true
}

// validate_rule_id checks the canonical grammar. Uniqueness is checked across
// the complete registry by validate_catalogue.
pub fn validate_rule_id(meta RuleMeta) ! {
	id := meta.id
	if is_numeric_rule_id(id) {
		return error('invalid rule id "${id}": numeric IDs are not allowed')
	}
	if id.len < 10 || id.len > 48 {
		return error('invalid rule id "${id}": expected 10 to 48 bytes')
	}
	if !is_rule_id_letter(id[0]) || id[id.len - 1] == `-` {
		return error('invalid rule id "${id}": expected a leading letter and alphanumeric ending')
	}
	mut tokens := [5]string{}
	mut count := 0
	mut start := 0
	for i, ch in id {
		if ch == `-` {
			if i == start || count == tokens.len - 1 {
				return error('invalid rule id "${id}": expected 3 to 5 non-empty tokens')
			}
			tokens[count] = unsafe { tos(id.str + start, i - start) }
			count++
			start = i + 1
		} else if !is_rule_id_letter(ch) && !is_rule_id_digit(ch) {
			return error('invalid rule id "${id}": only lowercase ASCII letters, digits and dashes are allowed')
		}
	}
	if count < 2 {
		return error('invalid rule id "${id}": expected 3 to 5 non-empty tokens')
	}
	tokens[count] = unsafe { tos(id.str + start, id.len - start) }
	prefix := match meta.category {
		'build' { 'build' }
		'ffi' { 'ffi' }
		'memory' { 'mem' }
		else { '' }
	}
	if tokens[0] != prefix {
		return error('invalid rule id "${id}": prefix does not match category "${meta.category}"')
	}
	if tokens[1] == prefix {
		return error('invalid rule id "${id}": subject repeats the category prefix')
	}
	if tokens[count] !in rule_defect_suffixes {
		return error('invalid rule id "${id}": unknown defect suffix')
	}
}

// validate_catalogue checks grammar, family ownership and global ID uniqueness.
pub fn validate_catalogue() ! {
	for family in rule_families {
		for i := 0; i < family.len; i++ {
			validate_family_rule(family.at(i), family.info)!
		}
	}
	ids := known_rule_ids()
	defer { unsafe { (&array(&ids)).free() } }
	for i := 1; i < ids.len; i++ {
		if ids[i - 1] == ids[i] {
			return error('duplicate rule id "${ids[i]}" in catalogue')
		}
	}
}

fn validate_family_rule(meta RuleMeta, family FamilyInfo) ! {
	validate_rule_id(meta)!
	// This rule's DRIFT binding is pending owner approval.
	pending_binding := meta.id == 'mem-interface-close-leak' && meta.contract == ''
	if meta.family != family.name || meta.category != family.category
		|| (meta.contract != family.contract && !pending_binding) {
		return error('rule "${meta.id}" does not match catalogue family "${family.name}"')
	}
}

fn rule_contract_label(meta RuleMeta) string {
	return if meta.contract == '' { 'pending owner approval' } else { meta.contract }
}

// format_rule_explanation renders the rule's applicability and remediation.
pub fn format_rule_explanation(rule_id string) !string {
	meta := lookup_rule(rule_id) or { return error('VL-E002: unknown rule id "${rule_id}"') }
	return format_rule_explain(meta)
}

fn format_rule_explain(meta RuleMeta) string {
	issue_label, issue_end := if meta.upstream_issue == '' {
		'', ''
	} else {
		'Upstream issue: ', '\n'
	}
	return 'Rule: ${meta.id}\nCategory: ${meta.category}\nFamily: ${meta.family}\nImpact: ${meta.impact}\nRisk: ${meta.risk}\nContract: ${rule_contract_label(meta)}\nGC none only: ${meta.gc_none_only}\nV versions: ${meta.version_spec}\nOrigin: ${meta.origin.str()}\n${issue_label}${meta.upstream_issue}${issue_end}Summary: ${meta.summary}\nFix: ${meta.fix_hint}\n'
}

// format_rules_verbose renders a plain-text table without policy severities.
pub fn format_rules_verbose() string {
	metas := all_rule_meta()
	defer { unsafe { (&array(&metas)).free() } }
	mut out := strings.new_builder((metas.len + 1) * 186)
	defer { unsafe { out.free() } }
	write_padded_field(mut out, 'Rule', 50)
	write_padded_field(mut out, 'Category', 10)
	write_padded_field(mut out, 'Family', 21)
	write_padded_field(mut out, 'Impact', 13)
	write_padded_field(mut out, 'Risk', 10)
	write_padded_field(mut out, 'Contract', 32)
	write_padded_field(mut out, 'GC none only', 14)
	write_padded_field(mut out, 'V versions', 18)
	write_padded_field(mut out, 'Origin', 16)
	out.writeln('Upstream issue')
	for meta in metas {
		write_rule_table_row(mut out, meta)
	}
	return copy_builder_text(mut out)
}

fn write_rule_table_row(mut out strings.Builder, meta RuleMeta) {
	write_padded_field(mut out, meta.id, 50)
	write_padded_field(mut out, meta.category, 10)
	write_padded_field(mut out, meta.family, 21)
	write_padded_field(mut out, meta.impact, 13)
	write_padded_field(mut out, meta.risk, 10)
	write_padded_field(mut out, rule_contract_label(meta), 32)
	write_padded_field(mut out, meta.gc_none_only.str(), 14)
	write_padded_field(mut out, meta.version_spec, 18)
	write_padded_field(mut out, meta.origin.str(), 16)
	out.writeln(rule_issue_cell(meta))
}

fn write_padded_field(mut out strings.Builder, value string, width int) {
	out.write_string(value)
	for i := value.len; i < width; i++ {
		out.write_u8(` `)
	}
}

// format_rules_markdown renders the README's rule catalogue columns.
pub fn format_rules_markdown() string {
	metas := all_rule_meta()
	defer { unsafe { (&array(&metas)).free() } }
	mut out := strings.new_builder(metas.len * 150)
	defer { unsafe { out.free() } }
	out.writeln('| Rule | Category | Family | Impact | Risk | Contract | Origin | Upstream issue |')
	out.writeln('| --- | --- | --- | --- | --- | --- | --- | --- |')
	for meta in metas {
		write_rule_markdown_row(mut out, meta)
	}
	return copy_builder_text(mut out)
}

fn write_rule_markdown_row(mut out strings.Builder, meta RuleMeta) {
	out.write_string('| `')
	out.write_string(meta.id)
	out.write_string('` | `')
	out.write_string(meta.category)
	out.write_string('` | `')
	out.write_string(meta.family)
	out.write_string('` | `')
	out.write_string(meta.impact)
	out.write_string('` | `')
	out.write_string(meta.risk)
	out.write_string('` | `')
	out.write_string(rule_contract_label(meta))
	out.write_string('` | `')
	out.write_string(meta.origin.str())
	out.write_string('` | ')
	out.write_string(rule_issue_cell(meta))
	out.writeln(' |')
}

fn rule_issue_cell(meta RuleMeta) string {
	return if meta.upstream_issue == '' { '-' } else { meta.upstream_issue }
}

const init_template_names = ['gc-none-v053', 'gc-default-v053', 'minimal']!

// known_init_templates lists the supported explicit policy templates.
pub fn known_init_templates() []string {
	mut names := []string{cap: init_template_names.len}
	for name in init_template_names {
		names << name
	}
	return names
}

// policy_template renders a named policy with explicit rule severities.
pub fn policy_template(name string) !string {
	if name !in init_template_names {
		return error('VL-E003: unknown template "${name}" (expected gc-none-v053, gc-default-v053, or minimal)')
	}
	metas := all_rule_meta()
	defer { unsafe { (&array(&metas)).free() } }
	gc_none := name == 'gc-none-v053'
	mut out := strings.new_builder(4096)
	defer { unsafe { out.free() } }
	out.write_string('# Explicit vlint policy (')
	out.write_string(name)
	out.writeln(').')
	out.writeln('version = 2\n\n[profile]')
	out.write_string('gc_none = ')
	out.writeln(gc_none.str())
	out.write_string('v_version = "')
	out.write_string(pinned_v_version)
	out.writeln('"')
	out.writeln('vlib_c_symbols = ["open", "read", "write", "close", "lstat", "stat", "rename", "mkdir", "rmdir", "fcntl", "dup2", "pipe"]')
	if gc_none {
		out.writeln('nonowning_containers = []')
	}
	out.writeln('\n[paths]\ninclude = ["**/*.v"]\nexclude = [".build/**", ".toolchain/**", "bridges/**"]\nbuild_files = ["Makefile"]\n\n[baseline]\npath = ""')
	for category in rule_categories {
		mut wrote_section := false
		for meta in metas {
			if meta.category != category || (name == 'minimal' && !meta.in_minimal_template) {
				continue
			}
			if !wrote_section {
				out.write_string('\n[rules.')
				out.write_string(category)
				out.writeln(']')
				wrote_section = true
			}
			gc_disabled := !gc_none && meta.gc_none_only
			severity := if gc_disabled { Severity.off } else { meta.template_severity }
			out.write_string(meta.id)
			out.write_string(' = "')
			out.write_string(severity.str())
			out.write_u8(`"`)
			if gc_disabled {
				out.write_string(' # gc_none only')
			}
			out.writeln('')
		}
	}
	return copy_builder_text(mut out)
}

// write_init_template publishes a complete template without clobbering any entry.
pub fn write_init_template(template_name string, out_path string) ! {
	text := policy_template(template_name)!
	defer { unsafe { text.free() } }
	if out_path == '' {
		return error('VL-E003: init output path must not be empty')
	}
	mut staging := arena.new()
	defer { staging.free() }
	staging.push()
	result := stage_init_template(out_path, text)
	staging.pop()
	if result == .exists {
		return error('VL-E003: refusing to overwrite existing file: ${out_path}')
	}
	if result == .failed {
		return error('VL-E003: cannot write init template: ${out_path}')
	}
}

enum InitWriteResult {
	written
	exists
	failed
}

fn stage_init_template(out_path string, text string) InitWriteResult {
	if init_target_exists(out_path) {
		return .exists
	}
	staging_name := '.vlint-init-${os.getpid()}-${time.sys_mono_now()}'
	staging_dir := os.join_path(os.dir(out_path), staging_name)
	os.mkdir(staging_dir, mode: 0o700) or { return .failed }
	defer { os.rmdir(staging_dir) or {} }
	pending := os.join_path(staging_dir, 'policy.toml')
	defer { os.rm(pending) or {} }
	os.write_file(pending, text) or { return .failed }
	written := os.read_file(pending) or { return .failed }
	if written != text {
		return .failed
	}
	// A hard link publishes the complete file atomically without replacing a racing writer.
	os.link(pending, out_path) or {
		return if init_target_exists(out_path) { .exists } else { .failed }
	}
	return .written
}

fn init_target_exists(path string) bool {
	if os.exists(path) {
		return true
	}
	$if windows {
		return os.is_link(path)
	} $else {
		os.readlink(path) or { return false }
		return true
	}
}
