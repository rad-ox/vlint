module rules

// -prod detection over policy build files, with the build lines behind it for --trace.
// Build files are only read as text: nothing in them is expanded by make or executed.
import arena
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
		mut words := read_build_prod(content, !trace)
		if words.used {
			uses_prod = true
		}
		if !trace {
			words.free()
			if uses_prod {
				return BuildProdAnalysis{
					uses_prod: true
				}
			}
			continue
		}
		mut newlines := newline_offsets(content)
		add_prod_origins(path, newlines, words, mut origins)
		words.free()
		makefile := is_makefile_path(path)
		mut referenced := map[string]bool{}
		defer { unsafe { referenced.free() } }
		mut recipe_prefix := u8(`\t`) // Only the script scan follows .RECIPEPREFIX.
		mut pos := 0
		for pos < content.len {
			end := build_command_end(content, pos)
			command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
			if command.len > 0 && command[0] != `#` {
				scan_recipe_functions(path, content, newlines, command, mut referenced, mut limits)
				if !makefile {
					scan_recipe_scripts(path, content, newlines, command, mut limits)
				} else if content[pos] == recipe_prefix {
					// A tab is already trimmed off command; other prefixes are not.
					skip := if recipe_prefix == `\t` { 0 } else { 1 }
					body := unsafe { command.substr_unsafe(skip, command.len) }
					scan_recipe_scripts(path, content, newlines, body, mut limits)
				} else if a := build_assignment(command) {
					recipe_prefix = next_recipe_prefix(a, recipe_prefix)
				} else if inline := inline_recipe(command) {
					scan_recipe_scripts(path, content, newlines, inline, mut limits)
				}
			}
			pos = end + 1
		}
		scan_variable_functions(path, content, newlines, mut referenced, mut limits)
		unsafe { newlines.free() }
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

// build_prod_origins lists, for one build file, the lines whose -prod a v command takes
// and the recipes that take it from a variable.
pub fn build_prod_origins(path string, content string) []config.RelatedLocation {
	mut origins := []config.RelatedLocation{}
	unsafe { origins.flags.set(.noslices) }
	mut words := read_build_prod(content, false)
	defer { words.free() }
	mut newlines := newline_offsets(content)
	defer { unsafe { newlines.free() } }
	add_prod_origins(path, newlines, words, mut origins)
	origins.sort_with_compare(compare_origins)
	unsafe { origins.flags.clear(.noslices) }
	return origins
}

// BuildProdWords are the offsets of the -prod words that v commands take, and of the
// words that take one from a variable.
struct BuildProdWords {
mut:
	used    bool
	flags   []int       // Ascending.
	recipes []BuildSpan // The first of each line, ascending.
}

fn (mut words BuildProdWords) free() {
	unsafe {
		words.flags.free()
		words.recipes.free()
	}
}

// read_build_prod reads the assignments of a build file once, then its commands. With
// stop_early it only answers whether -prod is used.
fn read_build_prod(content string, stop_early bool) BuildProdWords {
	mut scratch := arena.new()
	defer { scratch.free() }
	scratch.push()
	mut reader := BuildReader{
		reading: .prod_origin
		index:   new_build_index(content)
	}
	mut used := false
	mut target := ''
	mut pos := 0
	for pos < content.len && !(used && stop_early) {
		end := build_command_end(content, pos)
		command := trim_ascii_spaces(unsafe { content.substr_unsafe(pos, end) })
		if command.len > 0 && command[0] != `#` {
			if reader.index.scoped.len > 0 {
				target = recipe_target(content, pos, command, target)
			}
			reader.enter(target)
			if reader.recipe_uses_prod(command) {
				used = true
			}
		}
		pos = end + 1
	}
	mut flags := reader.flags.keys()
	flags.sort()
	scratch.pop()
	// The arena is still there to copy the results out of.
	return BuildProdWords{
		used:    used
		flags:   flags.clone()
		recipes: reader.recipes.clone()
	}
}

fn (mut r BuildReader) recipe_uses_prod(command string) bool {
	mut found := false
	mut start := 0
	for start < command.len {
		end := next_build_shell_break(command, start)
		part := unsafe { command.substr_unsafe(start, end) }
		if args := build_compiler_args(part, true) {
			r.reset()
			// VFLAGS applies without a reference: the command itself uses it.
			word := compiler_word(part, args)
			r.recipe = int(u64(word.str) - u64(r.index.content.str))
			r.recipe_len = word.len
			r.variable('VFLAGS', 0)
			r.recipe = -1
			text := BuildValue{
				text:   args
				parts:  [args]
				starts: [0]
			}
			r.read_v_words(text, 0, args.len, 0, 0)
			found = found || r.effect.prod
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

// add_prod_origins locates the -prod words of a build file, the first of each line.
fn add_prod_origins(path string, newlines []int, words BuildProdWords, mut origins []config.RelatedLocation) {
	mut last := 0
	for offset in words.flags {
		line, _ := offset_line_col(newlines, offset)
		if line != last {
			last = line
			origins << build_location('flag', path, newlines, offset, '-prod'.len,
				trace_prod_flag_message)
		}
	}
	for word in words.recipes {
		origins << build_location('recipe', path, newlines, word.offset, word.len,
			trace_prod_recipe_message)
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

fn newline_offsets(content string) []int {
	mut offsets := []int{cap: content.count('\n') + 1}
	for i, c in content {
		if c == `\n` {
			offsets << i
		}
	}
	return offsets
}

// offset_line_col returns the 1-based line and column of an offset, given the
// offsets of the line ends.
fn offset_line_col(newlines []int, offset int) (int, int) {
	mut low := 0
	mut high := newlines.len
	for low < high {
		middle := (low + high) / 2
		if newlines[middle] < offset {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low + 1, offset - if low > 0 { newlines[low - 1] } else { -1 }
}

// build_location owns its strings, so the result does not borrow the build input.
fn build_location(role string, path string, newlines []int, offset int, length int, message string) config.RelatedLocation {
	line, col := offset_line_col(newlines, offset)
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

fn add_limit(code string, path string, newlines []int, offset int, message string, mut limits []config.TraceLimit) {
	line, _ := offset_line_col(newlines, offset)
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

// variable_reference returns the name of a `$(NAME)` or `${NAME}` at i.
fn variable_reference(text string, i int) ?string {
	end := build_variable_end(text, i)
	if end < 0 {
		return none
	}
	mut name_end := i + 2
	for name_end < end && (text[name_end].is_alnum() || text[name_end] in [`_`, `-`, `.`]) {
		name_end++
	}
	return if name_end == end { unsafe { text.substr_unsafe(i + 2, end) } } else { none }
}

// add_variable_references records every `$(NAME)` or `${NAME}` mentioned in text.
fn add_variable_references(text string, mut referenced map[string]bool) {
	for i := 0; text.len - i > 2; i++ {
		if name := variable_reference(text, i) {
			referenced[name] = true
		}
	}
}

// follow_variables adds the variables that the referenced ones are defined through.
// The assignments of a name are read once, when it is first reached.
fn follow_variables(assignments []BuildAssignment, mut referenced map[string]bool) {
	// The assignments of a name, chained from the last one; 0 ends a chain.
	mut last := map[string]int{}
	defer { unsafe { last.free() } }
	mut previous := []int{len: assignments.len}
	defer { unsafe { previous.free() } }
	for i, a in assignments {
		previous[i] = last[a.name]
		last[a.name] = i + 1
	}
	mut queued := []bool{len: assignments.len}
	defer { unsafe { queued.free() } }
	mut queue := []int{cap: assignments.len}
	defer { unsafe { queue.free() } }
	for i, a in assignments {
		if a.name in referenced {
			queued[i] = true
			queue << i
		}
	}
	for next := 0; next < queue.len; next++ {
		value := assignments[queue[next]].value
		for i := 0; value.len - i > 2; i++ {
			if name := variable_reference(value, i) {
				referenced[name] = true
				for at := last[name]; at > 0 && !queued[at - 1]; at = previous[at - 1] {
					queued[at - 1] = true
					queue << at - 1
				}
			}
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
fn scan_recipe_functions(path string, content string, newlines []int, command string, mut referenced map[string]bool, mut limits []config.TraceLimit) {
	masked := mask_make_functions(command)
	defer { unsafe { masked.free() } }
	// The command as written still shows a v command inside `$(shell ...)`.
	scan_v_commands(path, content, newlines, command, command, mut referenced, mut limits)
	scan_v_commands(path, content, newlines, command, masked, mut referenced, mut limits)
}

// scan_v_commands finds the v commands in split and reads them at the same place in command.
fn scan_v_commands(path string, content string, newlines []int, command string, split string, mut referenced map[string]bool, mut limits []config.TraceLimit) {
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
					add_limit('make-function', path, newlines, content_offset(content,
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
fn scan_variable_functions(path string, content string, newlines []int, mut referenced map[string]bool, mut limits []config.TraceLimit) {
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
	follow_variables(assignments, mut referenced)
	for a in assignments {
		if a.name !in referenced {
			continue
		}
		for i in 0 .. a.value.len {
			close := make_function_end(a.value, i)
			if close >= 0 && mentions_prod(unsafe { a.value.substr_unsafe(i, close + 1) }) {
				add_limit('make-function', path, newlines, content_offset(content,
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
fn scan_recipe_scripts(path string, content string, newlines []int, command string, mut limits []config.TraceLimit) {
	mut quote := u8(0) // A quoted `#` does not start a comment.
	mut start := 0
	mut i := 0
	for i <= command.len {
		c := if i < command.len { command[i] } else { `\n` }
		if c in [` `, `\t`, `\n`, `\r`, `;`, `&`, `|`, `<`, `>`, `(`, `)`, `,`] {
			if is_script_word(unsafe { command.substr_unsafe(start, i) }) {
				add_limit('external-script', path, newlines, content_offset(content,
					u64(command.str) + u64(start)), trace_external_script_message, mut limits)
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
