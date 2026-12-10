local fixture = assert(vim.env.SRX_LSP_FIXTURE, "set SRX_LSP_FIXTURE")
local cases = vim.json.decode(table.concat(vim.fn.readfile(fixture .. "/case.json"), "\n"))
local temp = vim.fn.tempname()
local root = temp .. "/project"

local function run()
  vim.fn.mkdir(temp, "p")
  local function copy(name)
    local result = vim.system({ "cp", "-R", "--", fixture .. "/" .. name, temp }):wait(10000)
    assert(result.code == 0, result.stderr)
  end
  copy("project")
  if cases.catalog then
    copy("srx-pkgs")
  end

  local srx = assert(vim.env.SRX_BIN)
  local formatted = vim.system({ srx, "fmt", root .. "/main.srx" }, { text = true }):wait(5000)
  assert(formatted.code == 0, formatted.stderr)
  vim.opt.runtimepath:prepend(vim.fn.getcwd())
  require("syrox").setup({ cmd = { srx, "lsp" } })
  vim.cmd.edit(vim.fn.fnameescape(root .. "/main.srx"))
  local buffer = vim.api.nvim_get_current_buf()
  assert(vim.bo[buffer].filetype == "syrox")

  local client
  assert(vim.wait(10000, function()
    client = vim.lsp.get_clients({ bufnr = buffer, name = "syrox" })[1]
    return client and client.initialized
  end), "Syrox LSP did not attach")
  local uri = vim.uri_from_bufnr(buffer)
  local lines = vim.api.nvim_buf_get_lines(buffer, 0, -1, false)
  -- Fixture markers are ASCII, so byte and UTF-16 columns agree.
  local function find(needle)
    for index, line in ipairs(lines) do
      local column = line:find(needle, 1, true)
      if column then return index - 1, column - 1 end
    end
    error("missing fixture marker: " .. needle)
  end
  local function request(method, marker)
    local line, character = find(marker.needle)
    local reply, err = client:request_sync("textDocument/" .. method, {
      textDocument = { uri = uri },
      position = { line = line, character = character + marker.offset },
    }, 5000, buffer)
    assert(reply, vim.inspect(err))
    assert(not reply.err, vim.inspect(reply.err))
    return reply.result
  end

  local completion = request("completion", cases.completion)
  for _, label in ipairs(cases.completion.labels) do
    assert(vim.iter(completion.items):any(function(item)
      return item.label == label and (not cases.completion.detail
        or (item.detail and item.detail:find(cases.completion.detail, 1, true)))
    end), label)
  end
  local definition = request("definition", cases.definition)
  local file = vim.uri_to_fname(definition.uri)
  assert(vim.fs.normalize(file) == vim.fs.normalize(root .. "/" .. cases.definition.file), vim.inspect(definition))
  if cases.definition.declaration then
    local start, finish = definition.range.start, definition.range["end"]
    local line = vim.fn.readfile(file)[start.line + 1]
    assert(start.line == finish.line and line:sub(start.character + 1, finish.character) == cases.definition.declaration)
  end
  local hover = request("hover", cases.hover)
  assert(hover.contents.value:find(cases.hover.text, 1, true), vim.inspect(hover))
  local virtual = request("definition", cases.virtualSource)
  assert(virtual.uri:match("^syrox%-source:"))
  assert(vim.lsp.util.show_document(virtual, client.offset_encoding, { focus = true }), "open virtual std")
  assert(vim.bo.readonly and not vim.bo.modifiable, "virtual std must be read-only")
  assert(table.concat(vim.api.nvim_buf_get_lines(0, 0, -1, false), "\n"):find(cases.virtualSource.text, 1, true))

  vim.api.nvim_set_current_buf(buffer)
  local edits = { cases.diagnostic }
  vim.list_extend(edits, cases.additionalDiagnostics or {})
  for _, expected in ipairs(edits) do
    local row, column = find(expected.before)
    vim.api.nvim_buf_set_text(buffer, row, column, row, column + #expected.before, { expected.after })
    assert(vim.wait(10000, function()
      return vim.iter(vim.diagnostic.get(buffer)):any(function(item)
        return item.code == "srx.type-check" and item.message:find(expected.text, 1, true)
          and (not expected.hint or item.message:find(expected.hint, 1, true))
      end)
    end), "missing semantic diagnostic: " .. expected.text)
    vim.api.nvim_buf_set_lines(buffer, 0, -1, false, lines)
    assert(vim.wait(10000, function() return #vim.diagnostic.get(buffer) == 0 end), "stale diagnostic")
  end

  assert(client:supports_method("textDocument/formatting"))
  vim.lsp.buf.format({ bufnr = buffer, id = client.id, timeout_ms = 5000 })
  local actual = vim.api.nvim_buf_get_lines(buffer, 0, -1, false)
  assert(vim.tbl_contains(actual, cases.formattedLine), "document was not formatted")
  assert(table.concat(actual, "\n") .. (vim.bo[buffer].endofline and "\n" or "") == formatted.stdout, "formatting must match srx fmt")
  local again = client:request_sync("textDocument/formatting", {
    textDocument = { uri = uri }, options = { tabSize = 4, insertSpaces = true },
  }, 5000, buffer)
  assert(again and not again.err and #again.result == 0, "formatting must be idempotent")
  print("Neovim (" .. (cases.catalog and "catalog" or "local") .. "): diagnostics, completion, hover, navigation, formatting and virtual std passed")
end

local ok, err = xpcall(run, debug.traceback)
for _, client in ipairs(vim.lsp.get_clients({ name = "syrox" })) do client:stop(true) end
vim.fn.delete(temp, "rf")
if not ok then vim.api.nvim_err_writeln(err); vim.cmd("cquit 1") else vim.cmd("qa!") end
