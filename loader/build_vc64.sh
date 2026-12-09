if [ "$1" = "--wine" ]; then
    CC='wine ../cw/mwcceppc.exe'
else
    CC='../cw/mwcceppc.exe'
fi

# export FLAG=WAD_CONTENT
export FLAG=WAD_ARCHIVE

$CC -i . -I- -i ../k_stdlib -Cpp_exceptions off -enum int -Os -use_lmw_stmw on -fp hard -rostr -sdata 0 -sdata2 0 -D$FLAG -c -o kamekLoader.o kamekLoader.cpp
$CC -i . -I- -i ../k_stdlib -Cpp_exceptions off -enum int -Os -use_lmw_stmw on -fp hard -rostr -sdata 0 -sdata2 0 -D$FLAG -c -o vc64.o vc64.cpp

../Kamek kamekLoader.o vc64.o -static=0x800044C0 -output-code=loader.bin -output-riiv=loader.xml -valuefile=Code/loader.bin

# Or to inject directly into a DOL:
# ../Kamek kamekLoader.o vc64.o -static=0x800044C0 -input-dol=vc64.dol -output-dol=vc64_kamek.dol -output-map=vc64_kamek.map
