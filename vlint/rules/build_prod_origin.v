module rules

// -prod detection over policy build files, with the build lines behind it for --trace.
// Build files are only read as text: nothing in them is expanded by make or executed.
import vlint.config

const trace_prod_flag_message = '-prod is set here'
const trace_prod_recipe_message = 'this v recipe takes -prod from a variable'
const trace_make_function_message = 'make function that mentions -prod is not expanded'
const trace_external_script_message = 'the recipe names a script that is not read and may run v -prod'

const make_function_names = ['abspath', 'addprefix', 'addsuffix', 'and', 'basename', 'call', 'dir',
	'error', 'eval', 'file', 'filter', 'filter-out', 'findstring', 'firstword', 'flavor', 'foreach',
	'if', 'info', 'intcmp', 'join', 'lastword', 'let', 'notdir', 'or', 'origin', 'patsubst', 'realpath',
	'shell', 'sort', 'strip', 'subst', 'suffix', 'value', 'warning', 'wildcard', 'word', 'wordlist',
	'words']!

// BuildProdAnalysis is the -prod verdict for the build files and the evidence for it.
pub struct BuildProdAnalysis {
pub:
	uses_prod bool
	origins   []config.RelatedLocation // Sorted by file and line, without duplicates.
	limits    []config.TraceLimit      // Sorted by file and line, without duplicates.
}

// build_sources_use_prod reports whether any policy build file contains a V -prod build command.
pub fn build_sources_use_prod(build_sources map[string]string) bool {
	return scan_build_prod(build_sources, false).uses_prod
}

// analyze_build_prod also returns where -prod comes from and what could not be resolved.
pub fn analyze_build_prod(build_sources map[string]string) BuildProdAnalysis {
	return scan_build_prod(build_sources, true)
}

fn scan_build_prod(build_sources map[string]string, trace bool) BuildProdAnalysis {
	mut origins := []config.RelatedLocation{}
	mut limits := []config.TraceLimit{}
	unsafe {
		// Nothing slices these, so growth can release the previous buffer.
		origins.flags.set(.noslices)
		limits.flags.set(.noslices)
	}
	mut uses_prod := false
	for path, content in build_sources {
		// V clones map keys for iteration and leaves releasing them to the body.
		defer { unsafe { path.free() } }
		mut vars := build_flag_variables(content)
		defer { vars.free() }
		makefile := is_makefile_path(path)
		mut referenced := map[string]bool{}
		defer { unsafe { referenced.free() } }
		mut target := ''
		mut recipe_prefix := u8(`\t`) // Only the script scan follows .RECIPEPREFIX.
		mut pos := 0
		mut command_end := -1
		for pos < content.len {
			mut end := pos
			for end < content.len && content[end] != `\n` {
				end++
			}
			mut line_end := end
			if line_end > pos && content[line_end - 1] == `\r` {
				line_end--
			}
			raw_line := unsafe { content.substr_unsafe(pos, line_end) }
			if pos > command_end {
				command_end = build_command_end(content, pos)
				command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, command_end) })
				if command.len > 0 && command[0] != `#` {
					if raw_line.len > 0 && raw_line[0] != `\t` && vars.scoped.len > 0 {
						target = build_recipe_target(command) or { target }
					}
					mut local := scoped_build_flags(target, vars)
					mut hits := []ProdHit{}
					unsafe { hits.flags.set(.noslices) }
					matched := recipe_uses_prod(command, vars.global, local, trace, mut hits)
					if matched {
						uses_prod = true
					}
					for hit in hits {
						add_prod_origin(path, content, target, vars, local, hit, mut origins)
					}
					unsafe { hits.free() }
					free_build_flag_values(mut local)
					if matched && !trace {
						return BuildProdAnalysis{
							uses_prod: true
						}
					}
					if trace {
						scan_recipe_functions(path, content, command, mut referenced, mut limits)
						if !makefile {
							scan_recipe_scripts(path, content, command, mut limits)
						} else if raw_line.len > 0 && raw_line[0] == recipe_prefix {
							// A tab is already trimmed off command; other prefixes are not.
							skip := if recipe_prefix == `\t` { 0 } else { 1 }
							body := unsafe { command.substr_unsafe(skip, command.len) }
							scan_recipe_scripts(path, content, body, mut limits)
						} else if a := build_assignment(command) {
							recipe_prefix = next_recipe_prefix(a, recipe_prefix)
						} else if inline := inline_recipe(command) {
							scan_recipe_scripts(path, content, inline, mut limits)
						}
					}
				}
			}
			pos = if end < content.len { end + 1 } else { content.len }
		}
		if trace {
			scan_variable_functions(path, content, mut referenced, mut limits)
		}
	}
	origins.sort_with_compare(compare_origins)
	limits.sort_with_compare(compare_limits)
	compact_origins(mut origins)
	compact_limits(mut limits)
	unsafe {
		origins.flags.clear(.noslices)
		limits.flags.clear(.noslices)
	}
	return BuildProdAnalysis{
		uses_prod: uses_prod
		origins:   origins
		limits:    limits
	}
}

fn recipe_uses_prod(command string, global map[string]BuildFlagValue, local map[string]BuildFlagValue, collect bool, mut hits []ProdHit) bool {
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

// compiler_word returns the V executable that build_compiler_args found before args.
fn compiler_word(part string, args string) string {
	mut end := int(u64(args.str) - u64(part.str))
	for end > 0 && build_word_break(part[end - 1]) {
		end--
	}
	mut start := end
	for start > 0 && !build_word_break(part[start - 1]) {
		start--
	}
	for start < end && part[start] in [`@`, `-`, `+`] {
		start++
	}
	return unsafe { part.substr_unsafe(start, end) }
}

// add_prod_origin turns the addresses of one hit into build file locations.
fn add_prod_origin(path string, content string, target string, vars BuildFlagVariables, local map[string]BuildFlagValue, hit ProdHit, mut origins []config.RelatedLocation) {
	mut flag := content_offset(content, hit.flag)
	if flag < 0 {
		flag = concatenated_offset(content, target, vars, local, hit.flag)
	}
	if flag >= 0 {
		origins << build_location('flag', path, content, flag, '-prod'.len, trace_prod_flag_message)
	}
	if hit.recipe != 0 {
		recipe := content_offset(content, hit.recipe)
		if recipe >= 0 {
			origins << build_location('recipe', path, content, recipe, hit.recipe_len,
				trace_prod_recipe_message)
		}
	}
}

fn content_offset(content string, address u64) int {
	base := u64(content.str)
	return if address >= base && address - base < u64(content.len) {
		int(address - base)
	} else {
		-1
	}
}

// concatenated_offset maps an address inside a `+=` joined value back to the
// assignment in the build file that contributed it.
fn concatenated_offset(content string, target string, vars BuildFlagVariables, local map[string]BuildFlagValue, address u64) int {
	for name, value in local {
		defer { unsafe { name.free() } }
		base := u64(value.text.str)
		if value.owned && address >= base && address - base < u64(value.text.len) {
			mut parts := global_value_parts(content, name)
			// The parts are views of content: free only the arrays.
			defer { unsafe { (&array(&parts)).free() } }
			mut scoped := []string{cap: parts.len + vars.scoped.len + 1}
			defer { unsafe { (&array(&scoped)).free() } }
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
			return part_offset(content, scoped, int(address - base))
		}
	}
	for name, value in vars.global {
		defer { unsafe { name.free() } }
		base := u64(value.text.str)
		if value.owned && address >= base && address - base < u64(value.text.len) {
			mut parts := global_value_parts(content, name)
			defer { unsafe { (&array(&parts)).free() } }
			return part_offset(content, parts, int(address - base))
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

fn apply_value_part(a BuildAssignment, mut parts []string) {
	if parts.len > 0 && a.op == '?=' {
		return
	}
	if a.op != '+=' {
		parts.clear()
	}
	parts << a.value
}

fn part_offset(content string, parts []string, offset int) int {
	mut start := 0
	for part in parts {
		if offset >= start && offset < start + part.len {
			return content_offset(content, u64(part.str) + u64(offset - start))
		}
		start += part.len + 1
	}
	return -1
}

fn offset_line_col(content string, offset int) (int, int) {
	mut line := 1
	mut line_start := 0
	for i in 0 .. offset {
		if content[i] == `\n` {
			line++
			line_start = i + 1
		}
	}
	return line, offset - line_start + 1
}

// build_location owns its strings, so the result does not borrow the build input.
fn build_location(role string, path string, content string, offset int, length int, message string) config.RelatedLocation {
	line, col := offset_line_col(content, offset)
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

fn add_limit(code string, path string, content string, offset int, message string, mut limits []config.TraceLimit) {
	line, _ := offset_line_col(content, offset)
	limits << config.TraceLimit{
		code:    code
		file:    path.clone()
		line:    line
		message: message
	}
}

fn compare_origins(a &config.RelatedLocation, b &config.RelatedLocation) int {
	if a.file != b.file {
		return if a.file < b.file { -1 } else { 1 }
	}
	if a.line != b.line {
		return a.line - b.line
	}
	if a.role != b.role {
		return if a.role < b.role { -1 } else { 1 }
	}
	return a.col - b.col
}

fn compare_limits(a &config.TraceLimit, b &config.TraceLimit) int {
	if a.file != b.file {
		return if a.file < b.file { -1 } else { 1 }
	}
	if a.line != b.line {
		return a.line - b.line
	}
	return compare_strings(a.code, b.code)
}

// compact_origins drops repeated entries of a sorted array and releases their paths.
fn compact_origins(mut sorted []config.RelatedLocation) {
	mut kept := 0
	for i in 0 .. sorted.len {
		loc := sorted[i]
		if kept > 0 {
			last := sorted[kept - 1]
			if last.line == loc.line && last.role == loc.role && last.file == loc.file {
				unsafe { loc.file.free() }
				continue
			}
		}
		sorted[kept] = loc
		kept++
	}
	sorted.trim(kept)
}

fn compact_limits(mut sorted []config.TraceLimit) {
	mut kept := 0
	for i in 0 .. sorted.len {
		limit := sorted[i]
		if kept > 0 {
			last := sorted[kept - 1]
			if last.line == limit.line && last.code == limit.code && last.file == limit.file {
				unsafe { limit.file.free() }
				continue
			}
		}
		sorted[kept] = limit
		kept++
	}
	sorted.trim(kept)
}

// make_function_end returns the closing bracket of a make function call at start, or -1.
fn make_function_end(text string, start int) int {
	if text.len - start <= 2 || text[start] != `$` || text[start + 1] !in [`(`, `{`] {
		return -1
	}
	mut dollars := 0
	for i := start - 1; i >= 0 && text[i] == `$`; i-- {
		dollars++
	}
	if dollars % 2 == 1 {
		return -1 // `$$(...)` is left to the shell.
	}
	mut name_end := start + 2
	for name_end < text.len && (text[name_end].is_letter() || text[name_end] == `-`) {
		name_end++
	}
	if name_end >= text.len || text[name_end] !in [` `, `\t`, `\n`, `\r`, `\\`] {
		return -1
	}
	if unsafe { text.substr_unsafe(start + 2, name_end) } !in make_function_names {
		return -1
	}
	open := text[start + 1]
	close := if open == `(` { u8(`)`) } else { u8(`}`) }
	mut depth := 0
	for i := start + 1; i < text.len; i++ {
		if text[i] == open {
			depth++
		} else if text[i] == close {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

fn mentions_prod(text string) bool {
	for i in 0 .. text.len {
		rest := unsafe { text.substr_unsafe(i, text.len) }
		if rest.starts_with('-prod') && (i == 0 || !is_flag_byte(text[i - 1]))
			&& (rest.len == '-prod'.len || !is_flag_byte(rest['-prod'.len])) {
			return true
		}
	}
	return false
}

fn is_flag_byte(c u8) bool {
	return c.is_alnum() || c in [`-`, `_`]
}

// add_variable_references records every `$(NAME)` or `${NAME}` mentioned in text.
fn add_variable_references(text string, mut referenced map[string]bool) {
	for i := 0; text.len - i > 2; i++ {
		end := build_variable_end(text, i)
		if end < 0 {
			continue
		}
		mut name_end := i + 2
		for name_end < end && (text[name_end].is_alnum() || text[name_end] in [`_`, `-`, `.`]) {
			name_end++
		}
		if name_end == end {
			referenced[unsafe { text.substr_unsafe(i + 2, end) }] = true
		}
	}
}

// skip_shell_control_words drops what precedes a command inside a compound statement.
fn skip_shell_control_words(part string) string {
	mut start := 0
	for start < part.len {
		if build_word_break(part[start]) || part[start] in [`@`, `-`, `+`, `(`] {
			start++
			continue
		}
		mut end := start
		for end < part.len && !build_word_break(part[end]) {
			end++
		}
		if unsafe { part.substr_unsafe(start, end) } !in ['!', '{', 'do', 'elif', 'else', 'if',
			'then', 'time', 'until', 'while'] {
			break
		}
		start = end
	}
	return unsafe { part.substr_unsafe(start, part.len) }
}

// mask_make_functions returns a copy of command, of the same length, in which the
// blanks, quotes and operators inside a make function cannot split the command.
fn mask_make_functions(command string) string {
	mut bytes := command.bytes()
	defer { unsafe { bytes.free() } }
	mut i := 0
	for i < command.len {
		close := make_function_end(command, i)
		if close < 0 {
			i++
			continue
		}
		for j in i + 2 .. close {
			bytes[j] = `_`
		}
		i = close + 1
	}
	return bytes.bytestr()
}

// scan_recipe_functions reports make functions written in a v recipe and records
// which variables such recipes use.
fn scan_recipe_functions(path string, content string, command string, mut referenced map[string]bool, mut limits []config.TraceLimit) {
	masked := mask_make_functions(command)
	defer { unsafe { masked.free() } }
	// The command as written still shows a v command inside `$(shell ...)`.
	scan_v_commands(path, content, command, command, mut referenced, mut limits)
	scan_v_commands(path, content, command, masked, mut referenced, mut limits)
}

// scan_v_commands finds the v commands in split and reads them at the same place in command.
fn scan_v_commands(path string, content string, command string, split string, mut referenced map[string]bool, mut limits []config.TraceLimit) {
	mut start := 0
	for start < split.len {
		end := next_build_shell_break(split, start)
		words := unsafe { split.substr_unsafe(start, end) }
		if _ := build_compiler_args(skip_shell_control_words(words), true) {
			part := unsafe { command.substr_unsafe(start, end) }
			referenced['VFLAGS'] = true
			add_variable_references(part, mut referenced)
			for i in start .. end {
				close := make_function_end(command, i)
				if close >= 0 && mentions_prod(unsafe { command.substr_unsafe(i, close + 1) }) {
					add_limit('make-function', path, content, content_offset(content,
						u64(command.str) + u64(i)), trace_make_function_message, mut limits)
				}
			}
		}
		if end < split.len && split[end] == `#` {
			break
		}
		start = end + 1
	}
}

// scan_variable_functions reports make functions in the variables that v recipes use.
fn scan_variable_functions(path string, content string, mut referenced map[string]bool, mut limits []config.TraceLimit) {
	mut assignments := []BuildAssignment{cap: content.count('\n') + 1}
	defer { unsafe { assignments.free() } }
	mut pos := 0
	for pos < content.len {
		end := build_command_end(content, pos)
		if content[pos] != `\t` {
			line := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if a := build_assignment(line) {
				assignments << a
			} else if head := build_target_head(line) {
				if a := build_assignment(head.body) {
					assignments << a
				}
			}
		}
		pos = end + 1
	}
	// Follow variables that are defined through other variables.
	mut known := -1
	for known != referenced.len {
		known = referenced.len
		for a in assignments {
			if a.name in referenced {
				add_variable_references(a.value, mut referenced)
			}
		}
	}
	for a in assignments {
		if a.name !in referenced {
			continue
		}
		for i in 0 .. a.value.len {
			close := make_function_end(a.value, i)
			if close >= 0 && mentions_prod(unsafe { a.value.substr_unsafe(i, close + 1) }) {
				add_limit('make-function', path, content, content_offset(content,
					u64(a.value.str) + u64(i)), trace_make_function_message, mut limits)
			}
		}
	}
}

fn is_makefile_path(path string) bool {
	slash := path.last_index_u8(`/`)
	name := unsafe { path.substr_unsafe(slash + 1, path.len) }
	lower := name.to_lower()
	defer { unsafe { lower.free() } }
	return lower.starts_with('makefile') || lower.starts_with('gnumakefile')
		|| lower.ends_with('.mk')
}

// next_recipe_prefix returns the recipe prefix in force after an assignment. A value
// that is not literal cannot be followed and resets it to a tab.
fn next_recipe_prefix(a BuildAssignment, current u8) u8 {
	// make predefines .RECIPEPREFIX, so `?=` never assigns it.
	if a.name != '.RECIPEPREFIX' || a.op == '?=' || (a.op == '+=' && current != `\t`) {
		return current
	}
	value := trim_ascii_spaces(a.value)
	return if value == '' || value[0] in [`$`, `\r`] { u8(`\t`) } else { value[0] }
}

// inline_recipe returns the command of a `target: deps; command` rule line. As in
// make, the `;` is outside variable references and before any comment.
fn inline_recipe(command string) ?string {
	if _ := build_recipe_target(command) {
		mut depth := 0
		for i := 0; i < command.len; i++ {
			c := command[i]
			next := if i + 1 < command.len { command[i + 1] } else { u8(0) }
			if c == `\\` || (c == `$` && next == `$`) {
				i++
			} else if c == `$` && next in [`(`, `{`] {
				depth++
				i++
			} else if depth > 0 {
				if c in [`(`, `{`] {
					depth++
				} else if c in [`)`, `}`] {
					depth--
				}
			} else if c == `#` {
				break
			} else if c == `;` {
				return unsafe { command.substr_unsafe(i + 1, command.len) }
			}
		}
	}
	return none
}

// scan_recipe_scripts reports each word of a recipe command that names a .sh or .vsh
// file, whether or not the command runs it. Shell comments are not read.
fn scan_recipe_scripts(path string, content string, command string, mut limits []config.TraceLimit) {
	mut quote := u8(0) // A quoted `#` does not start a comment.
	mut start := 0
	mut i := 0
	for i <= command.len {
		c := if i < command.len { command[i] } else { `\n` }
		if c in [` `, `\t`, `\n`, `\r`, `;`, `&`, `|`, `<`, `>`, `(`, `)`, `,`] {
			if is_script_word(unsafe { command.substr_unsafe(start, i) }) {
				add_limit('external-script', path, content, content_offset(content, u64(command.str) +
					u64(start)), trace_external_script_message, mut limits)
			}
			i++
			start = i
		} else if c == `#` && quote == 0
			&& ((i == start && (i == 0 || command[i - 1] != `,`)) || is_make_prefix(command, i)) {
			for i < command.len && command[i] != `\n` {
				i++
			}
			start = i
		} else if c == `\\` && quote != `'` && i + 1 < command.len && command[i + 1] !in [
			`\n`,
			`\r`,
		] {
			i += 2
		} else {
			if c in [`'`, `"`] {
				if quote == 0 {
					quote = c
				} else if quote == c {
					quote = 0
				}
			}
			i++
		}
	}
}

// is_make_prefix reports whether only blanks and recipe prefixes precede end.
fn is_make_prefix(command string, end int) bool {
	for i in 0 .. end {
		if command[i] !in [` `, `\t`, `@`, `-`, `+`] {
			return false
		}
	}
	return true
}

// is_script_word ignores the quotes and the make, shell or sentence punctuation that
// close a word.
fn is_script_word(word string) bool {
	mut end := word.len
	for end > 0 && word[end - 1] in [`'`, `"`, `\``, `\\`, `{`, `}`, `]`, `:`, `.`, `!`, `?`] {
		end--
	}
	name := unsafe { word.substr_unsafe(0, end) }
	return name.ends_with('.sh') || name.ends_with('.vsh')
}

// attach_prod_trace explains -prod findings. Each finding owns its own copy of the origins.
fn attach_prod_trace(mut findings []config.Finding, reason string, origins []config.RelatedLocation) {
	for i in 0 .. findings.len {
		findings[i] = config.Finding{
			...findings[i]
			reason:  reason
			related: config.clone_related(origins)
		}
	}
}
