#!/bin/sh

set -eu
export LC_ALL=C

# shellcheck source=./set-utils.sh
. /usr/share/biserver/bin/set-utils.sh

########

if [ -n "${JAVA_MAX_RAM_PERCENTAGE-}" ]; then
	# Initial heap is a quarter of the maximum heap
	JAVA_HEAP_OPTS="-XX:InitialRAMPercentage=$(awk -v p="${JAVA_MAX_RAM_PERCENTAGE:?}" 'BEGIN{printf("%g",p/4)}') -XX:MaxRAMPercentage=${JAVA_MAX_RAM_PERCENTAGE:?}"
else
	JAVA_HEAP_OPTS="-Xms${JAVA_XMS:?} -Xmx${JAVA_XMX:?}"
fi
if [ "${JAVA_EXIT_ON_OOM-}" = 'true' ]; then
	JAVA_HEAP_OPTS="${JAVA_HEAP_OPTS:?} -XX:+ExitOnOutOfMemoryError"
fi
if [ -n "${JAVA_HEAP_DUMP_PATH-}" ]; then
	if [ ! -d "${JAVA_HEAP_DUMP_PATH:?}" ]; then
		logWarn "JAVA_HEAP_DUMP_PATH is not an existing directory: a heap dump will not be written if ${JAVA_HEAP_DUMP_PATH:?} already exists"
	fi
	JAVA_HEAP_OPTS="${JAVA_HEAP_OPTS:?} -XX:+HeapDumpOnOutOfMemoryError -XX:HeapDumpPath='${JAVA_HEAP_DUMP_PATH:?}'"
fi

export LD_LIBRARY_PATH="${CATALINA_HOME:?}"/lib:/lib/x86_64-linux-gnu:"${LD_LIBRARY_PATH-}"
export CATALINA_OPTS="\
	${JAVA_HEAP_OPTS:?} \
	-Dfile.encoding=utf8 \
	-Djava.locale.providers=COMPAT,SPI \
	-Dsun.rmi.dgc.client.gcInterval=3600000 \
	-Dsun.rmi.dgc.server.gcInterval=3600000 \
	-Dlog4j2.formatMsgNoLookups=true \
	-DSTRING_ONLY_USED_DB_TO_XML=N \
	-DDI_HOME='${BISERVER_HOME:?}/${SOLUTIONS_DIRNAME:?}/system/kettle/' \
	${CATALINA_OPTS_EXTRA-}"

logInfo "Starting Pentaho BI Server..."
cd "${CATALINA_HOME:?}"/bin
exec ./catalina.sh run
