.PRECIOUS: %.ll
MAKEFLAGS += --no-builtin-rules

SRC:=$(wildcard *.c)
TARGETS:=$(patsubst %.c, %, $(SRC))

all: ${TARGETS}

%.ll: %.c
	clang -emit-llvm -S -fno-discard-value-names -g -Xclang -disable-O0-optnone -c -o $@ $<

%: %.ll
	opt -load-pass-plugin=../build/DivZeroPass.so -passes=DivZero -disable-output $< > $@.out 2> $@.err
	@cat $@.out

clean:
	rm -f *.ll *.out *.err ${TARGETS}
