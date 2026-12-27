module rules

import arena
import os
import strings
import time
import v.parser
import v.pref
import v.token
import vlint.config

fn origin_summary(makefile string) []string {
	analysis := analyze_build_prod({
		'Makefile': makefile
	})
	return analysis.origins.map('${it.role}:${it.line}:${it.col}')
}

fn limit_summary(path string, content string) []string {
	analysis := analyze_build_prod({
		path: content
	})
	return analysis.limits.map('${it.code}:${it.line}')
}

fn recipe_limits(recipe string) []string {
	return limit_summary('Makefile', 'build:\n\t${recipe}\n')
}

fn header_limits(header string) []string {
	return limit_summary('Makefile', '${header}\n')
}

fn test_origins_follow_variables_to_the_physical_line() {
	assert origin_summary('build:\n\tv -prod .\n') == ['flag:2:4']
	// A continued recipe points at the continuation line.
	assert origin_summary('build:\n\tv \\\n\t\t-prod .\n') == ['flag:3:3']
	assert origin_summary('A = -prod\nB = $(A)\nbuild:\n\tv $(B) .\n') == ['flag:1:5', 'recipe:4:4']
	// The joined value of += is mapped back to the line that added -prod.
	assert origin_summary('F = -cg\nF += \\\n\t-prod\nbuild:\n\tv $(F) .\n') == [
		'flag:3:2',
		'recipe:5:4',
	]
	assert origin_summary('F = -prod\nF += -cg\nbuild:\n\tv $(F) .\n') == ['flag:1:5', 'recipe:4:4']
	assert origin_summary('F = -cg\nrel: F += -prod\nrel:\n\tv $(F) .\n') == [
		'flag:2:11',
		'recipe:4:4',
	]
	assert origin_summary('rel: F += -prod\nrel:\n\tv $(F) .\n') == ['flag:1:11', 'recipe:3:4']
	// VFLAGS applies without a reference.
	assert origin_summary('VFLAGS = -prod\nbuild:\n\tv -o app .\n') == ['flag:1:10', 'recipe:3:2']
	// An overwritten value is not an origin.
	assert origin_summary('F = -prod\nF = -cg\nbuild:\n\tv $(F) .\n') == []
}

fn test_origins_of_several_recipes_are_sorted_and_unique() {
	assert origin_summary('F = -prod\na:\n\tv $(F) .\n\tv -prod . && v -prod .\nb:\n\tv $(F) .\n') == [
		'flag:1:5',
		'recipe:3:4',
		'flag:4:4',
		'recipe:6:4',
	]
}

fn test_make_function_limits_cover_used_variables_and_v_recipes() {
	assert limit_summary('Makefile', 'F = $(if $(R),-prod,)\nbuild:\n\tv $(F) .\n') == [
		'make-function:1',
	]
	assert limit_summary('Makefile', 'M = $(if $(R),-prod)\nF = $(M)\nbuild:\n\tv $(F) .\n') == [
		'make-function:1',
	]
	assert limit_summary('Makefile', 'build:\n\tv $(if $(R),-prod) .\n') == ['make-function:2']
	assert limit_summary('Makefile', 'VFLAGS := \${if $(R),-prod}\nbuild:\n\tv .\n') == [
		'make-function:1',
	]
	// Not used by a v recipe, not -prod, a shell substitution, or a comment.
	assert limit_summary('Makefile', 'DOC = $(info use -prod)\nbuild:\n\tv .\n') == []
	assert limit_summary('Makefile', 'F = $(if $(R),-no-prod-options)\nbuild:\n\tv $(F) .\n') == []
	assert limit_summary('Makefile', 'build:\n\tv $$(if x,-prod) .\n') == []
	assert limit_summary('Makefile', 'build:\n\tv . # $(if $(R),-prod)\n') == []
}

fn test_external_script_limits_name_every_script_in_a_recipe() {
	for recipe in ['./build.sh', '@sh build.sh', 'cp build.sh out/', 'sh -n build.sh',
		'v run tools/build.vsh', "sh -c 'cd tools && ./build.sh'", r'sh -c "cd a && \"./b.sh\""',
		'$(shell ./gen.sh)', r'${SHELL} $(call run,a.sh,b)', "echo '# kept' build.sh"] {
		assert recipe_limits(recipe) == ['external-script:2'], recipe
	}
	for recipe in ['# ./build.sh', '@# ./build.sh', 'true # && ./build.sh', 'v . ;# build.vsh',
		'cp build.sh.in out/', 'ssh host uptime'] {
		assert recipe_limits(recipe) == [], recipe
	}
	// Outside recipes a makefile names nothing; other build files are command lists.
	assert limit_summary('Makefile', 'X = ./a.sh\nbuild: gen.sh\n\ttrue\n') == []
	assert limit_summary('Makefile', 'build: ; ./a.sh\n\ttrue # \\\n\t./b.sh \\\n\t&& ./c.sh\n') == [
		'external-script:1',
		'external-script:3',
		'external-script:4',
	]
	assert limit_summary('ci.yml', 'steps:\n  - run: ./build.sh\n') == ['external-script:2']
}

fn test_external_script_limits_find_the_inline_recipe_of_a_rule_header() {
	for header in ['build: | out ; ./build.sh', 'build: | out;./build.sh',
		'build: $(subst ;,x,a) | out ; ./build.sh', r'build: ${patsubst ;,(x),a} ; ./build.sh',
		r'build: a\;b ; ./build.sh', 'build: ; @./build.sh'] {
		assert header_limits(header) == ['external-script:1'], header
	}
	// Prerequisite names and commented or unexpanded text are not recipes.
	for header in ['build: gen.sh | out.vsh ; true', 'build: | out.sh', 'build: a # ; ./b.sh',
		'build: $(subst ;, b.sh ,a)', 'build: ; @# ./build.sh'] {
		assert header_limits(header) == [], header
	}
}

fn test_external_script_limits_tell_comments_from_arguments() {
	for recipe in ['curl -# -o ./build.sh https://example.invalid/file', 'x +# build.sh',
		'x @# build.sh', 'x a,# build.sh'] {
		assert recipe_limits(recipe) == ['external-script:2'], recipe
	}
	for recipe in ['@# ./build.sh', '@-# ./build.sh', '@ -# ./build.sh', '(true)# ./build.sh'] {
		assert recipe_limits(recipe) == [], recipe
	}
}

fn test_external_script_limits_ignore_sentence_punctuation() {
	for recipe in ['@echo "See ./build.sh."', '@echo "Use run.vsh!"', 'echo run.sh?',
		"echo 'try ./a.vsh...'"] {
		assert recipe_limits(recipe) == ['external-script:2'], recipe
	}
	assert recipe_limits('@echo "See build.sh.in."') == []
}

fn test_external_script_limits_follow_the_recipe_prefix() {
	assert limit_summary('Makefile', '.RECIPEPREFIX = >\nbuild:\n>./build.sh\n') == [
		'external-script:3',
	]
	assert limit_summary('Makefile', '.RECIPEPREFIX := >\r\nbuild:\r\n>@# ./a.sh\r\n># ./b.sh\r\n>-./c.sh\r\n') == [
		'external-script:5',
	]
	// The first character of the last assignment counts; an empty one restores the tab.
	assert limit_summary('Makefile', 'override .RECIPEPREFIX += ~!\na:\n~./a.sh\n.RECIPEPREFIX =\nb:\n\t./b.sh\n~./c.sh\n') == [
		'external-script:3',
		'external-script:6',
	]
	// `?=` does not replace the predefined value.
	assert limit_summary('Makefile', '.RECIPEPREFIX ?= >\nbuild:\n\t./build.sh\n') == [
		'external-script:3',
	]
	// The verdict does not depend on the prefix.
	sources := {
		'Makefile': '.RECIPEPREFIX = >\nbuild:\n>v -prod .\n'
	}
	assert analyze_build_prod(sources).uses_prod == build_sources_use_prod(sources)
}

fn test_make_function_limits_see_v_commands_after_shell_control_words() {
	for recipe in ['if true; then v $(if $(R),-prod,) .; fi', '@if v $(if $(R),-prod,) .; then :; fi',
		'for d in a; do v $(if $(R),-prod,) .; done', 'if x; then :; else v $(if $(R),-prod,) .; fi',
		'(v $(if $(R),-prod,) .)', '{ ! v $(if $(R),-prod,) .; }'] {
		sources := {
			'Makefile': 'build:\n\t${recipe}\n'
		}
		assert recipe_limits(recipe) == ['make-function:2'], recipe
		// The verdict that selects the findings stays as before.
		assert !build_sources_use_prod(sources), recipe
		assert !analyze_build_prod(sources).uses_prod, recipe
	}
	assert limit_summary('Makefile', 'F = $(if $(R),-prod,)\nbuild:\n\tif true; then v $(F) .; fi\n') == [
		'make-function:1',
	]
}

fn test_make_function_limits_skip_make_expressions_before_the_compiler() {
	for recipe in ['VFLAGS=$(if $(RELEASE),-prod,) v -o app .',
		'VFLAGS="$(if $(RELEASE),-prod,)" v -o app .', r'VFLAGS=${if $(R),-prod} v -o app .',
		"A=$(if x,';|&#') env v $(if $(R),-prod) .", 'X=$(shell pwd) v $(if $(R),-prod) .',
		'echo $(shell cd a && v $(if $(R),-prod) .)'] {
		sources := {
			'Makefile': 'build:\n\t${recipe}\n'
		}
		assert recipe_limits(recipe) == ['make-function:2'], recipe
		assert !build_sources_use_prod(sources), recipe
		assert !analyze_build_prod(sources).uses_prod, recipe
	}
	assert recipe_limits('VFLAGS=$(if $(R),-prod,) echo v .') == []
}

fn test_implicit_vflags_point_at_the_compiler_behind_a_wrapper() {
	assert origin_summary('VFLAGS = -prod\nbuild:\n\tenv \\\n\tv -o app .\n') == [
		'flag:1:10',
		'recipe:4:2',
	]
	assert origin_summary('VFLAGS = -prod\nbuild:\n\t@ccache v -o app .\n') == [
		'flag:1:10',
		'recipe:3:10',
	]
}

fn test_traced_search_keeps_the_boolean_result() {
	for content in ['', 'build:\n\tv .\n', 'build:\n\tv -prod .\n', 'build:\n\tv run x.v -prod\n',
		'F = -prod\nbuild:\n\tv -cflags "$(F)" .\n', 'F = $(if $(R),-prod,)\nbuild:\n\tv $(F) .\n'] {
		sources := {
			'Makefile': content
		}
		assert analyze_build_prod(sources).uses_prod == build_sources_use_prod(sources), content
	}
}

fn emit_one_traced(trace bool) config.Finding {
	related := [
		config.RelatedLocation{
			role: 'origin'
			file: 'a.v'
			line: 1
		},
	]
	mut mc := MemoryChecker{
		tree:              unsafe { nil }
		file_path:         'a.v'
		src:               'x\n'
		trace:             trace
		no_cap_decl_depth: map[string]int{}
	}
	mc.emit_traced('mem-push-free-uaf', .error, 0, 0, 'm', 'owned-copy', related, true)
	return mc.findings[0]
}

fn test_emit_helpers_keep_trace_data_only_when_tracing() {
	for trace in [false, true] {
		f := emit_one_traced(trace)
		assert f.reason == if trace { 'owned-copy' } else { '' }
		assert f.related.len == if trace { 1 } else { 0 }
		assert f.related_ordered == trace
	}
}

fn owned_related() []config.RelatedLocation {
	return [
		config.RelatedLocation{
			file: 'a.v'.clone()
		},
	]
}

// Ownership is observed under LSan: no dropped array or string may appear in its report.
fn test_emit_helpers_release_owned_locations_they_do_not_keep() {
	// Only the parsed file lives in the arena; the helpers run outside it.
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	mut prefs := pref.new_preferences()
	mut p := parser.Parser.new(prefs)
	ast := p.parse_text('a.v', 'module a\n')
	scratch.pop()
	for trace in [false, true]! {
		for sev in [config.Severity.off, .error]! {
			mut mc := MemoryChecker{
				tree:              unsafe { nil }
				file_path:         'a.v'
				src:               'x\n'
				trace:             trace
				no_cap_decl_depth: map[string]int{}
			}
			mc.emit_traced('mem-push-free-uaf', sev, 0, 0, 'm', '', owned_related(), false)
			mut fc := FfiChecker{
				file_path: 'a.v'
				src:       'module a\n'
				ast:       ast
				trace:     trace
			}
			fc.emit_traced('ffi-tos-c-call-hazard', sev, token.Pos{}, 'm', '', owned_related(), false)
			kept := if sev == .off { 0 } else { 1 }
			assert mc.findings.len == kept
			assert fc.findings.len == kept
			for findings in [mc.findings, fc.findings]! {
				for f in findings {
					assert f.related.len == if trace { 1 } else { 0 }
					f.free_trace()
					unsafe { f.fingerprint.free() }
				}
			}
			unsafe {
				mc.findings.free()
				mc.no_cap_decl_depth.free()
				fc.findings.free()
			}
		}
	}
}

// The readers below are the plain ones that the indexed readers replaced: every
// command copies the variables of its target and expands them on its own.

struct ScopedBuildAssignment {
	target     string
	assignment BuildAssignment
}

struct BuildFlagVariables {
mut:
	global map[string]BuildFlagValue
	scoped []ScopedBuildAssignment
}

fn record_build_flag(a BuildAssignment, mut values map[string]BuildFlagValue) {
	old := values[a.name] or {
		values[a.name] = BuildFlagValue{a.value, false}
		return
	}
	if a.op == '?=' {
		return
	}
	values[a.name] = if a.op == '+=' {
		BuildFlagValue{old.text + ' ' + a.value, true}
	} else {
		BuildFlagValue{a.value, false}
	}
}

fn build_flag_variables(content string) BuildFlagVariables {
	mut vars := BuildFlagVariables{}
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if a := build_assignment(line) {
				record_build_flag(a, mut vars.global)
			} else if head := build_target_head(line) {
				if a := build_assignment(head.body) {
					if vars.scoped.cap == 0 {
						vars.scoped = []ScopedBuildAssignment{cap: 8}
						unsafe { vars.scoped.flags.set(.noslices) }
					}
					vars.scoped << ScopedBuildAssignment{head.name, a}
				}
			}
		}
		pos = end + 1
	}
	return vars
}

struct FastMathFlags {
mut:
	fast            bool
	finite          bool
	msvc            bool
	expansions_left int = 512
}

fn (mut fp FastMathFlags) scan_flags(text string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, depth int) {
	if depth > 16 {
		return
	}
	mut start := 0
	for start < text.len {
		if build_word_break(text[start]) {
			start++
			continue
		}
		mut end := start
		for end < text.len && !build_word_break(text[end]) {
			end++
		}
		word := unsafe { text.substr_unsafe(start, end) }
		match word {
			'-ffast-math', '-Ofast', '-fast-math' { fp.fast = true }
			'-fno-fast-math' { fp.fast = false }
			'-ffinite-math-only' { fp.finite = true }
			'-fno-finite-math-only' { fp.finite = false }
			'/fp:fast' { fp.msvc = true }
			'/fp:precise', '/fp:strict' { fp.msvc = false }
			else {
				close := build_variable_end(word, 0)
				if close >= 0 && close == word.len - 1 && fp.expansions_left > 0 {
					name := unsafe { word.substr_unsafe(2, close) }
					val := local[name] or { global[name] }
					if val.text.len > 0 {
						fp.expansions_left--
						fp.scan_flags(val.text, global, local, depth + 1)
					}
				}
			}
		}
		start = end
	}
}

fn scoped_build_flags(target string, vars BuildFlagVariables) map[string]BuildFlagValue {
	mut local := map[string]BuildFlagValue{}
	for item in vars.scoped {
		if target == item.target {
			a := item.assignment
			if a.op == '+=' && a.name !in local {
				local[a.name] = BuildFlagValue{vars.global[a.name].text, false}
			}
			record_build_flag(a, mut local)
		}
	}
	return local
}

fn recipe_enables_fast_math(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue) bool {
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if _ := build_compiler_args(part, false) {
			mut fp := FastMathFlags{}
			for name in ['CFLAGS', 'VFLAGS', 'MODE_FLAGS']! {
				val := local[name] or { global[name] }
				fp.scan_flags(val.text, global, local, 0)
			}
			fp.scan_flags(part, global, local, 0)
			if fp.fast || fp.finite || fp.msvc {
				return true
			}
		}
		if end < command.len && command[end] == `#` {
			break
		}
		start = end + 1
	}
	return false
}

struct ProdLtoFlags {
mut:
	prod            bool
	no_default_lto  bool
	lto             i8
	object_input    bool
	expect_cflags   bool
	expansions_left int = 512
}

fn (mut flags ProdLtoFlags) scan_cflags(text string) {
	mut start := 0
	for start < text.len {
		if build_word_break(text[start]) {
			start++
			continue
		}
		mut end := start
		for end < text.len && !build_word_break(text[end]) {
			end++
		}
		word := unsafe { text.substr_unsafe(start, end) }
		if word == '-fno-lto' {
			flags.lto = -1
		} else if word == '-flto' || word.starts_with('-flto=') {
			flags.lto = 1
		} else if !word.starts_with('-') && (word.ends_with('.o') || word.ends_with('.obj')) {
			flags.object_input = true
		}
		start = end
	}
}

fn (mut flags ProdLtoFlags) scan_v_args(text string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, depth int) {
	if depth > 16 {
		return
	}
	mut start := 0
	for start < text.len {
		if text[start] in [` `, `\t`, `\n`, `\r`, `\\`] {
			start++
			continue
		}
		quote := text[start]
		quoted := quote in [`'`, `"`]
		word_start := if quoted { start + 1 } else { start }
		mut end := word_start
		for end < text.len && (if quoted {
			text[end] != quote
		} else {
			!build_word_break(text[end])
		}) {
			end++
		}
		word := unsafe { text.substr_unsafe(word_start, end) }
		start = if quoted || end == start { end + 1 } else { end }
		close := build_variable_end(word, 0)
		if close >= 0 && close == word.len - 1 && flags.expansions_left > 0 {
			name := unsafe { word.substr_unsafe(2, close) }
			val := local[name] or { global[name] }
			if val.text != '' {
				flags.expansions_left--
				if quoted && flags.expect_cflags {
					flags.scan_cflags(val.text)
					flags.expect_cflags = false
				} else {
					flags.scan_v_args(val.text, global, local, depth + 1)
				}
			}
		} else if flags.expect_cflags {
			flags.scan_cflags(word)
			flags.expect_cflags = false
		} else if word == '-cflags' || word == '-ldflags' {
			flags.expect_cflags = true
		} else if word == '-prod' {
			flags.prod = true
		} else if word in ['-no-prod-options', '-parallel-cc', '-shared'] {
			flags.no_default_lto = true
		} else if word in ['run', 'test'] {
			break
		}
	}
}

fn recipe_enables_prod_lto(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue) bool {
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if args := build_compiler_args(part, true) {
			mut flags := ProdLtoFlags{}
			vflags := local['VFLAGS'] or { global['VFLAGS'] }
			flags.scan_v_args(vflags.text, global, local, 0)
			flags.scan_v_args(args, global, local, 0)
			if flags.prod && !flags.object_input && flags.lto >= 0
				&& (!flags.no_default_lto || flags.lto > 0) {
				return true
			}
		}
		if end < command.len && command[end] == `#` {
			break
		}
		start = end + 1
	}
	return false
}

// add_prod_origin turns the addresses of one hit into build file locations.
fn oracle_add_prod_origin(path string, content string, target string, vars BuildFlagVariables, local map[string]BuildFlagValue, hit ProdHit, mut origins []config.RelatedLocation) {
	mut flag := content_offset(content, hit.flag)
	if flag < 0 {
		flag = concatenated_offset(content, target, vars, local, hit.flag)
	}
	if flag >= 0 {
		origins << oracle_location('flag', path, content, flag, '-prod'.len, trace_prod_flag_message)
	}
	if hit.recipe != 0 {
		recipe := content_offset(content, hit.recipe)
		if recipe >= 0 {
			origins << oracle_location('recipe', path, content, recipe, hit.recipe_len,
				trace_prod_recipe_message)
		}
	}
}

// concatenated_offset maps an address inside a `+=` joined value back to the
// assignment in the build file that contributed it.
fn concatenated_offset(content string, target string, vars BuildFlagVariables, local map[string]BuildFlagValue, address u64) int {
	for name, value in local {
		base := u64(value.text.str)
		if value.owned && address >= base && address - base < u64(value.text.len) {
			mut parts := global_value_parts(content, name)
			// The parts are views of content: free only the arrays.
			mut scoped := []string{cap: parts.len + vars.scoped.len + 1}
			for item in vars.scoped {
				if item.target == target && item.assignment.name == name {
					if item.assignment.op == '+=' && scoped.len == 0 {
						if parts.len == 0 {
							scoped << ''
						}
						scoped << parts
					}
					apply_value_part(item.assignment, mut scoped)
				}
			}
			return oracle_part_offset(content, scoped, int(address - base))
		}
	}
	for name, value in vars.global {
		base := u64(value.text.str)
		if value.owned && address >= base && address - base < u64(value.text.len) {
			mut parts := global_value_parts(content, name)
			return oracle_part_offset(content, parts, int(address - base))
		}
	}
	return -1
}

// global_value_parts follows record_build_flag, keeping each contributing slice.
fn global_value_parts(content string, name string) []string {
	// Every part comes from its own line, so the line count bounds the size.
	mut parts := []string{cap: content.count('\n') + 1}
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if a := build_assignment(line) {
				if a.name == name {
					apply_value_part(a, mut parts)
				}
			}
		}
		pos = end + 1
	}
	return parts
}

fn oracle_part_offset(content string, parts []string, offset int) int {
	mut start := 0
	for part in parts {
		if offset >= start && offset < start + part.len {
			return content_offset(content, u64(part.str) + u64(offset - start))
		}
		start += part.len + 1
	}
	return -1
}

fn oracle_recipe_uses_prod(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, collect bool, mut hits []ProdHit) bool {
	mut found := false
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if args := build_compiler_args(part, true) {
			mut flags := ProdScanFlags{
				collect: collect
			}
			unsafe { flags.hits.flags.set(.noslices) }
			vflags := local['VFLAGS'] or { global['VFLAGS'] }
			if collect {
				// VFLAGS applies without a reference: the command itself uses it.
				word := compiler_word(part, args)
				flags.recipe = u64(word.str)
				flags.recipe_len = word.len
			}
			flags.scan_v_args(vflags.text, global, local, 0)
			flags.recipe = 0
			flags.scan_v_args(args, global, local, 0)
			if flags.prod {
				found = true
				if !collect {
					return true
				}
				hits << flags.hits
			}
			unsafe { flags.hits.free() }
		}
		if end < command.len && command[end] == `#` {
			break
		}
		start = end + 1
	}
	return found
}

fn oracle_location(role string, path string, content string, offset int, length int, message string) config.RelatedLocation {
	mut line := 1
	mut line_start := 0
	for i in 0 .. offset {
		if content[i] == `\n` {
			line++
			line_start = i + 1
		}
	}
	col := offset - line_start + 1
	return config.RelatedLocation{
		role:     role
		file:     path.clone()
		line:     line
		col:      col
		end_line: line
		end_col:  col + length
		message:  message
	}
}

// OracleRead is what reading every command on its own, with its own copy of the
// variables, finds in a build file.
struct OracleRead {
mut:
	origins []string
	fast    []int
	lto     []int
}

fn oracle_read(content string) OracleRead {
	vars := build_flag_variables(content)
	mut out := OracleRead{}
	mut origins := []config.RelatedLocation{}
	mut target := ''
	mut pos := 0
	mut line := 1
	for pos < content.len {
		end := build_command_end(content, pos)
		command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
		if command.len > 0 && command[0] != `#` {
			if vars.scoped.len > 0 {
				target = recipe_target(content, pos, command, target)
			}
			local := scoped_build_flags(target, vars)
			mut hits := []ProdHit{}
			oracle_recipe_uses_prod(command, vars.global, local, true, mut hits)
			for hit in hits {
				oracle_add_prod_origin('Makefile', content, target, vars, local, hit, mut
					origins)
			}
			if recipe_enables_fast_math(command, vars.global, local) {
				out.fast << line
			}
			if recipe_enables_prod_lto(command, vars.global, local) {
				out.lto << line
			}
		}
		line += content[pos..end].count('\n') + 1
		pos = end + 1
	}
	origins.sort_with_compare(compare_origins)
	compact_origins(mut origins)
	out.origins = origins.map(origin_text(it))
	return out
}

fn origin_text(loc config.RelatedLocation) string {
	return '${loc.role}:${loc.line}:${loc.col}:${loc.end_line}:${loc.end_col}:${loc.message}'
}

// assert_reads_match compares the indexed readers with the oracle and returns how
// many places they found.
fn assert_reads_match(content string, policy config.Policy) int {
	want := oracle_read(content)
	sources := {
		'Makefile': content
	}
	analysis := analyze_build_prod(sources)
	assert analysis.origins.map(origin_text(it)) == want.origins, content
	assert build_prod_origins('Makefile', content).map(origin_text(it)) == want.origins, content
	assert build_sources_use_prod(sources) == analysis.uses_prod, content
	findings := check_build_file('Makefile', content, policy)
	assert findings.filter(it.rule_id == 'build-fast-math-fp-conflict').map(it.line) == want.fast, content
	assert findings.filter(it.rule_id == 'build-prod-lto-perf').map(it.line) == want.lto, content
	return want.origins.len + want.fast.len + want.lto.len
}

fn gen_next(mut state []u32, limit int) int {
	state[0] = state[0] * 1664525 + 1013904223
	return int((state[0] >> 8) % u32(limit))
}

fn gen_pick(mut state []u32, words []string) string {
	return words[gen_next(mut state, words.len)]
}

// gen_build_lines generates lines of the constructs that the build readers know.
fn gen_build_lines(mut state []u32, lines int) string {
	names := ['A', 'B', 'V', 'VFLAGS', 'CFLAGS', 'MODE_FLAGS']
	ops := ['=', ':=', '::=', '+=', '+=', '+=', '?=']
	words := ['-prod', '-prod', '-prod', '-g', '-cflags', '-ldflags', '-o', '-path', 'run', 'test',
		'$(A)', '\${B}', '$(A)', '$(B)', '$(VFLAGS)', '$(CFLAGS)', '"-prod"', "'$(A)'", '"$(B) -prod"',
		'"', "'", '\\', '#', ';', '&&', '|', '>&', 'x-prod', '-prod-x', '.', '$(', ')', 'v', '\r',
		'-ffast-math', '-fno-fast-math', '-Ofast', '-ffinite-math-only', '/fp:fast', '/fp:strict',
		'-fno-lto', '-flto', '-flto=thin', 'x.o', '-shared', '-no-prod-options', '"$(A)"', '$(NONE)']
	starts := ['v', 'v', 'v', './v', '/usr/bin/v', '$(V)', '\${V}', '@v', '-v', '+v', 'env v',
		'ccache v', 'FOO=1 v', "FOO='a b' v", 'FOO="a \\" b" v', 'echo v', 'cc', '$(CC)', 'v vet',
		'v fmt', 'v run', 'cd x && v', 'true; v', '# v']
	mut out := []string{cap: lines}
	for _ in 0 .. lines {
		mut line := ''
		kind := gen_next(mut state, 10)
		if kind < 4 {
			line = gen_pick(mut state, ['', '', '', 't1: ', 't2: ', 't1:', 'export ', 'override ',
				' ', '\t']) + gen_pick(mut state, names) + gen_pick(mut state, [' ', '']) +
				gen_pick(mut state, ops)
		} else if kind < 8 {
			line = gen_pick(mut state, ['\t', '\t', '\t@', '', 't1: dep; ', '  ']) +
				gen_pick(mut state, starts)
		} else if kind == 8 {
			line = gen_pick(mut state, ['t1:', 't2:', 't3: dep', 't1 : ', '', '#', '\r'])
		}
		for _ in 0 .. gen_next(mut state, 5) {
			// vlint:allow(mem-loop-concat-alloc): released with the scratch arena
			line += gen_pick(mut state, [' ', ' ', ' ', '\t', '']) + gen_pick(mut state, words)
		}
		out << line + gen_pick(mut state, ['\n', '\n', '\n', '\n', ' \\\n', '\r\n'])
	}
	return out.join('')
}

// gen_value_words writes words of a shared value: mostly references and flags, and
// with the share of percent the words that change how the others are read.
fn gen_value_words(mut state []u32, mut out []string, percent int, max int) {
	names := ['A', 'B', 'C', 'S', 'VFLAGS', 'CFLAGS']
	plain := ['-prod', '-prod', '-g', '-d', 'x', '.', '-fno-lto', '-flto', 'y.o', '-Ofast',
		'-fno-fast-math']
	odd := ['-cflags', '-o', '-path', 'run', 'test', '"', "'", '"-prod"', ';', '#', '\\', "'$(A)'",
		'"$(B) -prod"']
	for _ in 0 .. gen_next(mut state, max) {
		kind := gen_next(mut state, 100)
		if kind < percent {
			out << ' ' + gen_pick(mut state, odd)
		} else if kind < 55 {
			out << ' ' + gen_pick(mut state, ['$(', '$(', '"$(']) + gen_pick(mut state, names) + ')'
		} else {
			out << ' ' + gen_pick(mut state, plain)
		}
	}
}

// gen_shared_values generates long shared values under targets that assign some of
// their names; a large one passes the expansion limit, and a deep one the depth limit.
fn gen_shared_values(mut state []u32, round int) string {
	names := ['A', 'B', 'C', 'S', 'VFLAGS', 'CFLAGS']
	ops := ['+=', '+=', '+=', '=', ':=', '?=']
	percent := [0, 1, 3, 10][round % 4]
	large := round % 50 == 0
	// A large value writes a few thousand words.
	mut out := []string{cap: 8192}
	if large {
		out << 'S = -d y\n'
	}
	if round % 7 == 0 {
		for i in 0 .. 20 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			out << 'X${i} += $(X${i + 1})' + gen_pick(mut state, ['', ' -prod']) + '\n'
		}
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 'X20 = -prod\nA += $(X${gen_next(mut state, 10)})\n'
		if round % 14 == 0 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			out << 't1: X${gen_next(mut state, 21)} = -Ofast\n'
		}
	}
	targets := 1 + gen_next(mut state, 6)
	for _ in 0 .. 4 + gen_next(mut state, if large { 90 } else { 40 }) {
		kind := gen_next(mut state, 20)
		if kind < 11 {
			name := if large && gen_next(mut state, 3) > 0 {
				'VFLAGS'
			} else {
				gen_pick(mut state, names)
			}
			out << name + ' +='
			gen_value_words(mut state, mut out, percent, 5)
			if large {
				for _ in 0 .. gen_next(mut state, 30) {
					out << ' $(S)'
				}
			}
		} else if kind < 14 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			out << 't${gen_next(mut state, targets)}: ' + gen_pick(mut state, names) + ' ' +
				gen_pick(mut state, ops)
			gen_value_words(mut state, mut out, percent, 4)
		} else {
			if gen_next(mut state, 2) == 0 {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				out << 't${gen_next(mut state, targets)}:\n'
			}
			out << gen_pick(mut state, ['\tv', '\tv', '\tcc'])
			gen_value_words(mut state, mut out, percent, 7)
		}
		out << gen_pick(mut state, ['\n', '\n', '\n', ' \\\n'])
	}
	return out.join('')
}

fn sanitized_build() bool {
	mut found := false
	for name in ['ASAN_OPTIONS', 'TSAN_OPTIONS']! {
		value := os.getenv(name)
		found = found || value != ''
		unsafe { value.free() }
	}
	return found
}

fn oracle_policy() config.Policy {
	return config.Policy{
		rules: {
			'build-fast-math-fp-conflict': config.Severity.warn
			'build-prod-lto-perf':         config.Severity.warn
		}
	}
}

// The indexed readers share what commands and targets read alike: they must find what
// reading every command on its own finds.
fn test_indexed_readers_match_reading_every_command() {
	rounds := if sanitized_build() { 100 } else { 600 }
	policy := oracle_policy()
	defer { unsafe { policy.rules.free() } }
	mut state := [u32(1)]
	defer { unsafe { state.free() } }
	mut found := 0
	for round in 0 .. rounds {
		mut scratch := arena.new()
		scratch.push()
		found += assert_reads_match(gen_build_lines(mut state, 4 + round % 24), policy)
		found += assert_reads_match(gen_shared_values(mut state, round), policy)
		scratch.pop()
		scratch.free()
	}
	assert found > rounds
}

// Thousands of targets add to a long shared value, or assign a name it reads, and one
// target has thousands of recipes: the shared part is read once for all of them, by
// the origin, fast-math and LTO readers alike.
fn test_build_readers_read_a_shared_value_once() {
	count := 3000
	limit := if sanitized_build() { 120 * time.second } else { 1500 * time.millisecond }
	policy := oracle_policy()
	defer { unsafe { policy.rules.free() } }
	for shape in ['own-value', 'read-name', 'one-target', 'long-value'] {
		mut scratch := arena.new()
		scratch.push()
		mut shared := strings.new_builder(count * 48)
		mut recipes := strings.new_builder(count * 48)
		if shape == 'long-value' {
			shared.writeln('VFLAGS = $(OPT)' + ' -d abc'.repeat(count))
		}
		for i in 0 .. count {
			match shape {
				'own-value' {
					shared.writeln('VFLAGS += -d feature')
					// vlint:allow(mem-loop-alloc): four shapes, released with the scratch arena
					recipes.writeln('r${i}: VFLAGS += -prod\nr${i}:\n\tv -o app .')
				}
				'read-name' {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					shared.writeln('O${i} = -d f${i}\nVFLAGS += $(O${i})')
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					recipes.writeln('r${i}: O${i % 100} = -prod\nr${i}:\n\tv -o app .')
				}
				'long-value' {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					recipes.writeln('r${i}: OPT = -prod\nr${i}:\n\tv -o app .')
				}
				else {
					shared.writeln('VFLAGS += -d feature')
					recipes.writeln('all: VFLAGS += -prod\n\tv -o app .')
				}
			}
		}
		content := shared.str() + 'all:\n' + recipes.str()
		mut watch := time.new_stopwatch()
		origins := build_prod_origins('Makefile', content)
		read_origins := watch.elapsed()
		watch = time.new_stopwatch()
		findings := check_build_file('Makefile', content, policy)
		checked := watch.elapsed()
		recipe_count := origins.count(it.role == 'recipe')
		flag_count := origins.count(it.role == 'flag')
		lto_count := findings.count(it.rule_id == 'build-prod-lto-perf')
		scratch.pop()
		scratch.free()
		assert read_origins < limit, '${shape}: ${read_origins}'
		assert checked < limit, '${shape}: ${checked}'
		assert recipe_count == count, shape
		assert flag_count == if shape == 'read-name' { 100 * (count / 100) } else { count }, shape
		assert lto_count == count, shape
	}
}

// indexed_read reads every command of a file with one reader, as the rules do, and
// returns the reader with what it kept.
fn indexed_read(index &BuildIndex, reading BuildReading) BuildReader {
	mut reader := BuildReader{
		reading: reading
		index:   unsafe { index }
	}
	content := index.content
	mut target := ''
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
		if command.len > 0 && command[0] != `#` {
			target = recipe_target(content, pos, command, target)
			reader.enter(target)
			if reading == .prod_origin {
				reader.recipe_uses_prod(command)
			} else if reading == .fast_math {
				reader.recipe_enables_fast_math(command)
			} else if args := build_compiler_args(command, true) {
				reader.recipe_enables_prod_lto(args)
			}
		}
		pos = end + 1
	}
	return reader
}

// scoped_shape writes the shapes in which many targets assign names that the values
// shared by their commands read.
fn scoped_shape(shape string, count int) string {
	// vlint:allow(mem-builder-buf-leak): released with the scratch arena
	mut shared := strings.new_builder(count * 48)
	// vlint:allow(mem-builder-buf-leak): released with the scratch arena
	mut recipes := strings.new_builder(count * 64)
	if shape == 'quoted-list' {
		shared.write_string('CFLAGS = "')
	}
	if shape == 'replaced' {
		shared.writeln('OPT = $(U)')
	}
	for i in 0 .. count {
		match shape {
			'aliases', 'indirect', 'unrelated', 'mixed', 'replaced' {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				shared.writeln('F${i} = $(OPT) -d feature${i}\nVFLAGS += $(F${i})')
				// The second shape also gives every target a value of its own.
				other := match shape {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					'unrelated' { 'r${i}: U${i} = x\n' }
					// Each target its own value of a name it does not read.
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					'mixed', 'replaced' { 'r${i}: U = -d u${i}\n' }
					else { '' }
				}
				// Each target its own global value, also through another one.
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				suffix := if shape == 'indirect' { ' -d $(E${i})' } else { '' }
				if shape == 'indirect' {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					recipes.writeln('D${i} = u${i}\nE${i} = $(D${i})')
				}
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				recipes.writeln('r${i}: OPT = -prod${suffix}\n${other}r${i}:\n\tv -o app .')
			}
			'quoted-list' {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				shared.write_string('$(F${i}) ')
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				recipes.writeln('r${i}: F${i} = -ffast-math\nr${i}:\n\tv $(CFLAGS) -o app .')
			}
			'prod-global', 'prod-nested' {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				shared.writeln('F${i} = $(OPT) -d feature${i}\nVFLAGS += $(F${i})')
				// Each target a global value of its own that holds the flag.
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				value := if shape == 'prod-nested' {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					'E${i} = $(D${i})\nr${i}: OPT = $(E${i})'
				} else {
					// vlint:allow(mem-loop-alloc): released with the scratch arena
					'r${i}: OPT = $(D${i})'
				}
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				recipes.writeln('D${i} = -prod\n${value}\nr${i}: F${i} = -g\nr${i}:\n\tv -o app .')
			}
			else {
				// vlint:allow(mem-loop-alloc): released with the scratch arena
				recipes.writeln('r${i}: F${i} = -prod\nr${i}:\n\tv $(F${i}) .')
			}
		}
	}
	if shape == 'quoted-list' {
		shared.writeln('"')
	}
	if shape == 'mixed' {
		// One target reads that name through its own value of OPT.
		recipes.writeln('special: OPT = $(U)\nspecial:\n\tv .')
	}
	// vlint:allow(mem-builder-str-leak): released with the scratch arena
	return shared.str() + recipes.str()
}

// Targets that give a name equal values share its reads, one that differs in a name
// reads again only along it, and the sets of names grow with the file. A name that only
// the value of another target, or a replaced global one, refers to makes no difference.
fn test_build_readers_keep_shared_scoped_reads_linear() {
	count := 4000
	limit := if sanitized_build() { 120 * time.second } else { 1500 * time.millisecond }
	for shape in ['aliases', 'indirect', 'unrelated', 'mixed', 'replaced', 'quoted-list', 'distinct',
		'prod-global', 'prod-nested'] {
		mut scratch := arena.new()
		scratch.push()
		content := scoped_shape(shape, count)
		watch := time.new_stopwatch()
		index := new_build_index(content)
		fast := indexed_read(index, .fast_math).memo.len
		lto := indexed_read(index, .prod_lto).memo.len
		reader := indexed_read(index, .prod_origin)
		origin := reader.memo.len
		holes := hole_cost(reader)
		sets := index.sets.size()
		elapsed := watch.elapsed()
		origins := build_prod_origins('Makefile', content)
		flags := origins.count(it.role == 'flag')
		scratch.pop()
		scratch.free()
		assert elapsed < limit, '${shape}: ${elapsed}'
		assert fast <= 40 * count, '${shape}: ${fast}'
		assert lto <= 40 * count, '${shape}: ${lto}'
		assert origin <= 40 * count, '${shape}: ${origin}'
		assert sets <= 100 * count, '${shape}: ${sets}'
		assert holes <= 40 * count, '${shape}: ${holes}'
		// Every target's own -prod line is found through the reads it shares.
		assert flags == if shape == 'quoted-list' { 0 } else { count }, shape
	}
}

// hole_cost is what the hole sets of a reader and their replays take up.
fn hole_cost(reader BuildReader) int {
	mut cost := reader.replayed.len + reader.placed.len
	for set in reader.hole_sets {
		cost += 1 + set.joined.len
	}
	return cost
}

// origin_lines returns the lines of the origins with a role.
fn origin_lines(origins []config.RelatedLocation, role string) []int {
	return origins.filter(it.role == role).map(it.line)
}

// A value that many lines add -prod to is read by many names that each add a flag of
// their own: their hole sets refer to its set and do not copy it.
fn test_build_readers_share_wide_hole_sets() {
	count := 3000
	limit := if sanitized_build() { 120 * time.second } else { 1500 * time.millisecond }
	// The wide value belongs to the target, or is a global one that its values name.
	for owner in ['all: ', '']! {
		mut scratch := arena.new()
		scratch.push()
		mut makefile := strings.new_builder(count * 96)
		for i in 0 .. count {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('${owner}FLAGS += -prod -d feature${i}')
		}
		other := if owner == '' { 'all: ' } else { '' }
		for i in 0 .. count {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('${owner}OPT${i} = -prod\n${other}F${i} = $(FLAGS) $(OPT${i})')
		}
		makefile.writeln('all:')
		for i in 0 .. count {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('\tv $(F${i}) -o app${i} .')
		}
		content := makefile.str()
		watch := time.new_stopwatch()
		reader := indexed_read(new_build_index(content), .prod_origin)
		cost := hole_cost(reader)
		origins := build_prod_origins('Makefile', content)
		elapsed := watch.elapsed()
		flags := origin_lines(origins, 'flag')
		recipes := origin_lines(origins, 'recipe')
		mut wrong := 0
		if flags.len == 2 * count && recipes.len == count {
			for i in 0 .. count {
				// Every line of the wide value, then every line of a flag of its own.
				wrong += int(flags[i] != i + 1) + int(flags[count + i] != count + 2 * i + 1)
				wrong += int(recipes[i] != 3 * count + 2 + i)
			}
		}
		flag_count := flags.len
		recipe_count := recipes.len
		scratch.pop()
		scratch.free()
		assert elapsed < limit, '${owner}: ${elapsed}'
		assert cost <= 12 * count, '${owner}: ${cost}'
		assert flag_count == 2 * count, '${owner}: ${flag_count}'
		assert recipe_count == count, '${owner}: ${recipe_count}'
		assert wrong == 0, owner
	}
}

// The -prod words of global values that read alike are found through the references
// of each target, also below several of them and beside those of target values.
fn test_origins_through_global_values_that_read_alike() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := oracle_policy()
	for aliases in [1, 3, 300] {
		mut makefile := strings.new_builder(aliases * 48 + 2048)
		for i in 0 .. aliases {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('F${i} = $(OPT) -d f${i}\nVFLAGS += $(F${i})')
		}
		for i, gap in [' ', '   ', ' \\\n ', '  ']! {
			// Alike values with the flags at other columns, but for one broken line.
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('G${i} = -d g${gap}-prod -prod\nD${i} = $(G${i}) -prod $(U) $(G${i})')
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('E${i} = $(D${i})${gap}$(G${i})')
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('t${i}: OPT = $(E${i}) -prod\nt${i}: U = -prod\nt${i}:\n\tv .')
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('s${i}: OPT += -d s${gap}$(E${i})\ns${i}:\n\tv .\n\tv $(OPT) .')
		}
		assert assert_reads_match(makefile.str(), policy) > 0
	}
}

// Targets sharing a read each get the -prod words of their own lines, the first of
// each line, also through nested values and past the expansion limit.
fn test_origins_of_shared_reads_stay_on_the_lines_of_each_target() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := oracle_policy()
	for aliases in [1, 3, 300] {
		mut makefile := strings.new_builder(aliases * 48)
		for i in 0 .. aliases {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('F${i} = $(OPT) -d f${i}\nVFLAGS += $(F${i})')
		}
		for i in 0 .. 4 {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			makefile.writeln('t${i}: OPT = $(DEEP) -prod -prod \\\n -prod\nt${i}: DEEP = -prod\nt${i}:\n\tv .')
		}
		assert assert_reads_match(makefile.str(), policy) > 0
	}
	// A shared value reaches a flag through names that only the target's values write,
	// beside the global values it replaces, adds to or leaves alone.
	for global in ['', 'OPT = $(G)\n', 'G = -prod\nOPT += $(G)\n'] {
		for op in ['=', '+=', '?='] {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			mut chain := global + 'F = $(OPT) -d f\nVFLAGS += $(F)\n'
			for i, flag in ['-prod', '-g', '-prod'] {
				// vlint:allow(mem-loop-concat-alloc): released with the scratch arena
				chain += chained_target(i, op, flag)
			}
			assert assert_reads_match(chain, policy) > 0, chain
		}
	}
}

// gen_named_globals writes targets that each name global values of their own, which
// read alike or not: through another name, in a cycle, empty, with a flag, or assigned
// by a target after all. A large one runs out of expansions inside them.
fn gen_named_globals(mut state []u32, round int) string {
	leaves := ['', 'u', 'w', '-d u', '-prod', '-prod -prod', '-d u \\\n -prod', '$(P)', '$(P) -prod',
		'-g', '-fno-lto', '-flto', 'x.o', '-Ofast', '-fno-fast-math', 'run', '-cflags', '-o', '"-flto"',
		'-cflags "', '$(NONE)', '$(G0)', '$(G1)', '"$(G1)"', '$(OPT)', '$(G2) $(G3)', '$(G3) $(G2)']
	count := 3 + gen_next(mut state, 4)
	mut out := []string{cap: 2048}
	for i in 0 .. 4 {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 'G${i} = ' + gen_pick(mut state, ['-flto', '-fno-lto', '-Ofast', '-d g', 'x.o',
			'']) +
			'\n'
	}
	out << 'P = -prod\n'
	for i in 0 .. count {
		// A few kinds of value, so that names often read alike.
		mut value := gen_pick(mut state, leaves)
		if gen_next(mut state, 3) == 0 {
			// vlint:allow(mem-loop-concat-alloc): released with the scratch arena
			value += ' ' + gen_pick(mut state, leaves)
		}
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 'D${i} = ${value}\n'
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		wrap := gen_pick(mut state, ['$(D${i})', '$(D${i})', '"$(D${i})"', '$(E${i}) $(D${i})',
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			'$(D${i}) -flto', '$(OPT)', '$(G0) $(P)'])
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 'E${i} = ${wrap}\n'
	}
	mut shared := 'VFLAGS = $(F)'
	if round % 3 == 0 {
		// Enough references to pass the expansion limit part of the way.
		shared += ' $(S)'.repeat(495 + gen_next(mut state, 20))
		out << 'S = -d s\n'
	}
	before := gen_pick(mut state, ['', '-cflags', '-o', '-d'])
	out << 'F = ${before} $(OPT) ' + gen_pick(mut state, ['', '-prod', '-flto', '-fno-lto']) + '\n' +
		shared + '\nCFLAGS = $(OPT)\n'
	for i in 0 .. count {
		name := gen_pick(mut state, ['D', 'E'])
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		word := gen_pick(mut state, ['$(${name}${i})', '$(${name}${i})', '"$(${name}${i})"'])
		head := gen_pick(mut state, ['-prod', '-cflags', '-o', '-d', ''])
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		tail := gen_pick(mut state, ['', '-prod', '-flto', '$(E${gen_next(mut state, count)})'])
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 't${i}: OPT = ${head} ${word} ${tail}\nt${i}:\n\tv .\n'
	}
	if gen_next(mut state, 4) == 0 {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		out << 't0: D${gen_next(mut state, count)} = -prod\n'
	}
	return out.join('')
}

// Targets that name different global values share reads only when those read alike.
fn test_indexed_readers_tell_named_global_values_apart() {
	rounds := if sanitized_build() { 100 } else { 600 }
	policy := oracle_policy()
	defer { unsafe { policy.rules.free() } }
	mut state := [u32(7)]
	defer { unsafe { state.free() } }
	mut found := 0
	for round in 0 .. rounds {
		mut scratch := arena.new()
		scratch.push()
		found += assert_reads_match(gen_named_globals(mut state, round), policy)
		scratch.pop()
		scratch.free()
	}
	assert found > rounds
}

// Global values that differ only in where their flag stands, or in that one is empty
// and the other blank, which alone costs an expansion, do not stand for each other.
fn test_origins_of_named_global_values_keep_what_tells_them_apart() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := oracle_policy()
	named := 'F = $(OPT)\nt0: OPT = $(D0)\nt0:\n\tv .\nt1: OPT = $(D1)\nt1:\n\tv .\n'
	assert assert_reads_match('VFLAGS = $(F)\nD0 = -prod\nD1 = -prod\n' + named, policy) > 0
	// The last reference is the 512th expansion of the target with the empty value.
	long := 'VFLAGS = $(F)' + ' $(S)'.repeat(509) + ' $(LAST)\nS = x\nLAST = -prod\n'
	for values in ['D0 =\nD1 = \\\n\n', 'D0 = \\\n\nD1 =\n']! {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		assert assert_reads_match(long + values + named, policy) > 0, values
	}
}

// Values that read alike write their flags elsewhere. One that differs only in where
// a line ends, or in how it goes on with the open quoted word of a global value, keeps
// its own.
fn test_origins_of_values_that_read_alike_stay_on_their_lines() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	policy := oracle_policy()
	mut alike := 'F = $(OPT) -d f\nVFLAGS += $(F)\n'
	for i, value in ['-d a -prod -prod', '-d bbbb -prod \\\n -prod', '-d cc   -prod -prod'] {
		// vlint:allow(mem-loop-concat-alloc): released with the scratch arena
		alike += valued_target(i, 'OPT =', value)
	}
	assert assert_reads_match(alike, policy) > 0
	// Each part of the open word: an option value or not, a flag, a reference.
	openings := ['-cflags "', '-o "', '-prod "', '-cflags "-fno-lto ', '-cflags "\$(', '-cflags "\$(F)']!
	endings := ['-Da" -prod', '-Dbb" -prod', '-flto" -prod -prod', 'x.o" \\\n -prod', ') -prod" -g',
		')" -prod', '-prod', '"']!
	for opening in openings {
		for quote in ['"', "'"]! {
			// vlint:allow(mem-loop-alloc): released with the scratch arena
			mut split := split_quote_head(opening.replace('"', quote))
			for i, ending in endings {
				// vlint:allow(mem-loop-alloc, mem-loop-concat-alloc): released with the scratch arena
				split += valued_target(i, 'VFLAGS +=', ending.replace('"', quote))
			}
			assert assert_reads_match(split, policy) > 0, split
		}
	}
}

// split_quote_head writes a global VFLAGS that ends inside a quoted word.
fn split_quote_head(opening string) string {
	return 'F = -prod\nVFLAGS += $(F) ${opening}\n'
}

// valued_target writes a target that assigns a value, and two recipes of it.
fn valued_target(i int, assignment string, value string) string {
	return 't${i}: ${assignment} ${value}\nt${i}:\n\tv .\n\tv -cflags x .\n'
}

// chained_target writes a target whose OPT reaches a flag through two more of its values.
fn chained_target(i int, op string, flag string) string {
	return 't${i}: OPT ${op} $(U)\nt${i}: U = $(W)\nt${i}: W = ${flag}\nt${i}:\n\tv .\n'
}

// Variables defined in file order are followed from the used one back, each once.
fn test_make_function_limits_follow_a_long_chain_once() {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	defer { scratch.pop() }
	count := 20000
	mut makefile := strings.new_builder(count * 48)
	makefile.writeln('F0 = $(shell echo -prod)')
	for i in 1 .. count + 1 {
		// vlint:allow(mem-loop-alloc): released with the scratch arena
		makefile.writeln('F${i} = $(F${i - 1})')
	}
	makefile.writeln('all:\n\tv $(F${count}) .')
	sources := {
		'Makefile': makefile.str()
	}
	watch := time.new_stopwatch()
	analysis := analyze_build_prod(sources)
	elapsed := watch.elapsed()
	limit := if sanitized_build() { 120 * time.second } else { 1500 * time.millisecond }
	assert elapsed < limit, elapsed.str()
	assert analysis.limits.map('${it.code}:${it.line}') == ['make-function:1']
}
