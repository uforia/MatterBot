#!/usr/bin/env python3

BINDS = ['@upi', '@ttp']
CHANS = ['debug']
APIURL = {
    'unprotectit':   {'url': 'https://unprotect.it/api', # The site: only used for the links to its technique pages.
                      # The project's data, as one archive of its public repository. The cache is built from it.
                      'archive': 'https://codeload.github.com/Unprotect-Project/ContributeV2/tar.gz/refs/heads/main'},
    'attackmatrix':  {'url': 'http://149.210.137.179:8008/api/explore'},
}
CONTENTTYPE = 'application/json'
CACHE = 'commands/unprotectit/unprotectit.json'
LANGS = '''Actionscript, as, as3
AppleScript 	applescript
Bash 	bash, sh
Clojure 	clojure
CoffeeScript 	coffescript, coffee, coffee-script
C/C++ 	cpp, c++, c
C# 	cs, c#, csharp
CSS 	css
D 	d, dlang
Dart 	dart
Delphi 	delphi
Diff 	diff, patch, udiff
Django 	django
Dockerfile 	dockerfile, docker
Elixir 	elixir, ex, exs
Erlang 	erlang, erl
Fortran 	fortran
F# 	fsharp
G-Code 	gcode
Go 	go, golang
Groovy 	groovy
Handlebars 	handlebars, hbs, mustache
Haskell 	haskell, hs
Haxe 	haxe
Java 	java
JavaScript 	javascript, js
JSON 	json
Julia 	julia, jl
Kotlin 	kotlin
LaTeX 	latex, tex
Less 	less
Lisp 	lisp
Lua 	lua
Makefile 	makefile, make, mf, gnumake, bsdmake
Markdown 	markdown, md, mkd
Matlab 	matlab, m
Objective C 	objectivec, objective_c, objc
OCaml 	ocaml
Perl 	perl, pl
PostgreSQL 	pgsql, postgres, postgresql
PHP 	php, php3, php4, php5
PowerShell 	powershell, posh
Puppet 	puppet, pp
Python 	python, py
R 	r, s
Ruby 	ruby, rb
Rust 	rust, rs
Scala 	scala
Scheme 	scheme
SCSS 	scss
Smalltalk 	smalltalk, st, squeak
SQL 	sql
Stylus 	stylus, styl
Swift 	swift
Text 	text
TypeScript 	typescript, ts, tsx
VB.Net 	vbnet, vb, visualbasic
VBScript 	vbscript
Verilog 	verilog
VHDL 	vhdl
HTML, XML 	html, xml
YAML 	yaml, yml
'''
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'Search the Unprotect project (unprotect.it) and return any matching techniques, code snippets and detection rules '
                '(YARA, CAPA, Sigma). On its first run, the module builds a cache from the project\'s public repository, so the '
                'very first query will be slow.',
    },
    'rebuildcache': {
        'args': None,
        'desc': 'Force a rebuild of the cache: one download of the project\'s repository. Please use this sparingly.',
    },
}
