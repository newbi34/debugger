#include <stdio.h>

void print()
{
    int c = 2;
    int d = 1;
    printf("HELLO FROM DEBUGGEE\n");
    int x = c + d;
}

int main() 
{ 
    print();
    int a = 5;
    int b = 7;
    
    test();

    printf("debuggee: %d\n", a + b);
    int x = 2 * a;
    printf("LAST\n");
    return 0;
}

void test()
{
    int x;
}