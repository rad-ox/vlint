module rules

import arena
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
