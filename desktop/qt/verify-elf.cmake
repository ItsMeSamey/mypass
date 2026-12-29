file(SHA256 "${LIBRARY}" actual)
if(NOT actual STREQUAL SHA)
  message(FATAL_ERROR "Staged core changed")
endif()
function(dynamic file result)
  execute_process(COMMAND "${CMAKE_COMMAND}" -E env LC_ALL=C "${READELF}" -dW "${file}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE tags)
  if(NOT rc EQUAL 0)
    message(FATAL_ERROR "Cannot inspect ELF dynamic tags")
  endif()
  set("${result}" "${tags}" PARENT_SCOPE)
endfunction()
dynamic("${LIBRARY}" core)
dynamic("${BINARY}" exe)
if(NOT core MATCHES "[(]SONAME[)][^\n]*[[]libmypass_core[.]so[]]" OR
   core MATCHES "[(](RPATH|RUNPATH)[)]")
  message(FATAL_ERROR "Expected exact private core SONAME without runtime paths")
endif()
if(MODE STREQUAL "loader")
  # Root resume never loads a DSO, and headless dispatch loads only the
  # exact selected module at runtime. Check direct ELF tags, not a promise.
  if(exe MATCHES "[(](RPATH|RUNPATH)[)]" OR
     exe MATCHES "[(]NEEDED[)][^\n]*[[]lib(Qt|mypass|crypto|GL|OpenGL)" OR
     exe MATCHES "[(]NEEDED[)][^\n]*[[]/")
    message(FATAL_ERROR "Thin loader has unexpected mapped UI/core dependency")
  endif()
elseif(MODE STREQUAL "ui")
  if(NOT exe MATCHES "[(]NEEDED[)][^\n]*[[]libmypass_core[.]so[]]" OR
     NOT exe MATCHES "[(]RUNPATH[)][^\n]*[[][$]ORIGIN[]]" OR
     exe MATCHES "[(]RPATH[)]" OR exe MATCHES "[(]NEEDED[)][^\n]*[[]/")
    message(FATAL_ERROR "Unexpected private UI dependency or runpath")
  endif()
else()
  if(NOT exe MATCHES "[(]NEEDED[)][^\n]*[[]libmypass_core[.]so[]]" OR
     NOT exe MATCHES "[(]RUNPATH[)][^\n]*[[][$]ORIGIN/[.][.]/lib/mypass[]]" OR
     exe MATCHES "[(]RPATH[)]" OR exe MATCHES "[(]NEEDED[)][^\n]*[[]/")
    message(FATAL_ERROR "Unexpected linked fixture dependency or runpath")
  endif()
endif()
