int swloop(int x, int *p) {
  int r = 0;
  while (1) {
    switch (x) {
      case 0: *p = 1; r += 1; break;
      case 1:
        if (r > 5) goto after;
        *p = 2;
        r += 2;
        break;
      case 2: *p = 3; r += 3; break;
      case 3: *p = 4; r += 4; break;
      case 4: *p = 5; r += 5; break;
      default: *p = 6; r -= 1; break;
    }
    if (r > 10) break;
    x--;
  }
after:
  return r;
}
