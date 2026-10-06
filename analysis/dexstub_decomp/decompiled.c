// AppComponentFactory.<clinit>@V @ 0x8d0
static
{
  throw new NoClassDefFoundError(); /*0x8da*/
}

// NCGPAppComponentFactory.<clinit>@V @ 0x8ec
static
{
  System.loadLibrary(a1: "ncgp"); /*0x8f0*/
}

// NCGPAppComponentFactory.<init>@V @ 0x908
public NCGPAppComponentFactory()
{
  super(); /*0x908*/
}

// NCGPAppComponentFactory.instantiateActivity@LLLL @ 0x920
public android.app.Activity NCGPAppComponentFactory.instantiateActivity(
        ClassLoader p0,
        String p1,
        android.content.Intent p2)
{
  return (android.app.Activity)NCGP.Init(a1: new Object[] { p0, p1, p2 }); /*0x934*/
}

// NCGPAppComponentFactory.instantiateApplication@LLL @ 0x948
public android.app.Application NCGPAppComponentFactory.instantiateApplication(ClassLoader p0, String p1)
{
  return (android.app.Application)NCGP.Init(a1: new Object[] { p0, p1 }); /*0x95c*/
}

// NCGPAppComponentFactory.instantiateClassLoader@LLL @ 0x970
public ClassLoader NCGPAppComponentFactory.instantiateClassLoader(
        ClassLoader p0,
        android.content.pm.ApplicationInfo p1)
{
  return (ClassLoader)NCGP.Init(a1: new Object[] { p0, p1 }); /*0x984*/
}

// NCGPAppComponentFactory.instantiateProvider@LLL @ 0x998
public android.content.ContentProvider NCGPAppComponentFactory.instantiateProvider(ClassLoader p0, String p1)
{
  return (android.content.ContentProvider)NCGP.Init(a1: new Object[] { p0, p1 }); /*0x9ac*/
}

// NCGPAppComponentFactory.instantiateReceiver@LLLL @ 0x9c0
public android.content.BroadcastReceiver NCGPAppComponentFactory.instantiateReceiver(
        ClassLoader p0,
        String p1,
        android.content.Intent p2)
{
  return (android.content.BroadcastReceiver)NCGP.Init(a1: new Object[] { p0, p1, p2 }); /*0x9d4*/
}

// NCGPAppComponentFactory.instantiateService@LLLL @ 0x9e8
public android.app.Service NCGPAppComponentFactory.instantiateService(
        ClassLoader p0,
        String p1,
        android.content.Intent p2)
{
  return (android.app.Service)NCGP.Init(a1: new Object[] { p0, p1, p2 }); /*0x9fc*/
}

// NCGPApplication.<clinit>@V @ 0xa10
static
{
  System.loadLibrary(a1: "ncgp"); /*0xa14*/
}

// NCGPApplication.<init>@V @ 0xa2c
public NCGPApplication()
{
  super(); /*0xa2c*/
}

// NCGPApplication.attachBaseContext@VL @ 0xa44
public void NCGPApplication.attachBaseContext(android.content.Context p0)
{
  super.attachBaseContext(p0); /*0xa44*/
  NCGP.Init(a1: new Object[] { this, p0 }); /*0xa52*/
}

// NCGPApplication.onConfigurationChanged@VL @ 0xa6c
public void NCGPApplication.onConfigurationChanged(android.content.res.Configuration p0)
{
  super.onConfigurationChanged(p0); /*0xa6c*/
}

// NCGPApplication.onCreate@V @ 0xa84
public void NCGPApplication.onCreate()
{
  if ( NCGP.Load() ) /*0xa84*/
    super.onCreate(); /*0xa90*/
}

// NCGPApplication.onLowMemory@V @ 0xaa8
public void NCGPApplication.onLowMemory()
{
  super.onLowMemory(); /*0xaa8*/
}

// NCGPApplication.onTerminate@V @ 0xac0
public void NCGPApplication.onTerminate()
{
  super.onTerminate(); /*0xac0*/
}

// NCGPApplication.onTrimMemory@VI @ 0xad8
public void NCGPApplication.onTrimMemory(int p0)
{
  super.onTrimMemory(p0); /*0xad8*/
}

// R.<init>@V @ 0xaf0
private R()
{
  super(); /*0xaf0*/
}

