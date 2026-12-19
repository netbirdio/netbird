//go:build darwin && !ios

package server

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// nsUTF8StringEncoding is NSUTF8StringEncoding from NSString.h.
const nsUTF8StringEncoding = 4

// nsPasteboardTypeString is the value of AppKit's NSPasteboardTypeString, the
// plain-text UTI. Using the literal saves resolving the exported NSString.
const nsPasteboardTypeString = "public.utf8-plain-text"

const appKitPath = "/System/Library/Frameworks/AppKit.framework/AppKit"

var (
	appKitOnce sync.Once
	appKitErr  error

	clsNSAutoreleasePool objc.Class
	clsNSPasteboard      objc.Class
	clsNSString          objc.Class
	clsNSURL             objc.Class
	clsNSWorkspace       objc.Class

	selAlloc                objc.SEL
	selInit                 objc.SEL
	selDrain                objc.SEL
	selAutorelease          objc.SEL
	selString               objc.SEL
	selInitWithBytes        objc.SEL
	selUTF8String           objc.SEL
	selLengthOfBytes        objc.SEL
	selGeneralPasteboard    objc.SEL
	selClearContents        objc.SEL
	selSetStringForType     objc.SEL
	selStringForType        objc.SEL
	selURLWithString        objc.SEL
	selSharedWorkspace      objc.SEL
	selOpenURL              objc.SEL
	selStringWithUTF8String objc.SEL
)

// loadAppKit maps AppKit into the process, which registers NSPasteboard and
// NSWorkspace with the Objective-C runtime, and resolves the classes and
// selectors used here. It runs once; later calls return the first result.
func loadAppKit() error {
	appKitOnce.Do(func() {
		if _, err := purego.Dlopen(appKitPath, purego.RTLD_NOW|purego.RTLD_GLOBAL); err != nil {
			appKitErr = fmt.Errorf("load AppKit: %w", err)
			return
		}
		clsNSAutoreleasePool = objc.GetClass("NSAutoreleasePool")
		clsNSPasteboard = objc.GetClass("NSPasteboard")
		clsNSString = objc.GetClass("NSString")
		clsNSURL = objc.GetClass("NSURL")
		clsNSWorkspace = objc.GetClass("NSWorkspace")
		if clsNSAutoreleasePool == 0 || clsNSPasteboard == 0 || clsNSString == 0 ||
			clsNSURL == 0 || clsNSWorkspace == 0 {
			appKitErr = errors.New("AppKit classes not registered")
			return
		}

		selAlloc = objc.RegisterName("alloc")
		selInit = objc.RegisterName("init")
		selDrain = objc.RegisterName("drain")
		selAutorelease = objc.RegisterName("autorelease")
		selString = objc.RegisterName("string")
		selInitWithBytes = objc.RegisterName("initWithBytes:length:encoding:")
		selUTF8String = objc.RegisterName("UTF8String")
		selLengthOfBytes = objc.RegisterName("lengthOfBytesUsingEncoding:")
		selStringWithUTF8String = objc.RegisterName("stringWithUTF8String:")
		selGeneralPasteboard = objc.RegisterName("generalPasteboard")
		selClearContents = objc.RegisterName("clearContents")
		selSetStringForType = objc.RegisterName("setString:forType:")
		selStringForType = objc.RegisterName("stringForType:")
		selURLWithString = objc.RegisterName("URLWithString:")
		selSharedWorkspace = objc.RegisterName("sharedWorkspace")
		selOpenURL = objc.RegisterName("openURL:")
	})
	return appKitErr
}

// withAutoreleasePool runs fn inside its own NSAutoreleasePool, so the
// autoreleased objects fn creates are freed when it returns. Callers are
// arbitrary goroutines on threads with no pool of their own. A pool belongs to
// the thread that created it, and a goroutine may move between threads between
// calls, so the goroutine is locked to its thread until the pool is drained.
func withAutoreleasePool(fn func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pool := objc.ID(clsNSAutoreleasePool).Send(selAlloc).Send(selInit)
	defer pool.Send(selDrain)
	fn()
}

// newNSString returns an autoreleased NSString holding text. The bytes are
// copied, so text may contain NUL. Invalid UTF-8 yields nil.
func newNSString(text string) objc.ID {
	if text == "" {
		return objc.ID(clsNSString).Send(selString)
	}
	b := []byte(text)
	s := objc.ID(clsNSString).Send(selAlloc).Send(selInitWithBytes,
		unsafe.Pointer(&b[0]), uint(len(b)), uint(nsUTF8StringEncoding))
	runtime.KeepAlive(b)
	if s == 0 {
		return 0
	}
	return s.Send(selAutorelease)
}

// goStringFromNSString copies at most limit bytes of an NSString's UTF-8 form,
// dropping a character the limit cut in half.
// The UTF8String buffer lives only as long as the enclosing autorelease pool,
// so the copy has to be made inside it.
func goStringFromNSString(s objc.ID, limit int) string {
	if s == 0 {
		return ""
	}
	n := objc.Send[uint](s, selLengthOfBytes, uint(nsUTF8StringEncoding))
	if n == 0 {
		return ""
	}
	p := objc.Send[unsafe.Pointer](s, selUTF8String)
	if p == nil {
		return ""
	}
	return trimPartialRune(string(unsafe.Slice((*byte)(p), min(int(n), limit))))
}

// pasteboardSetString replaces the general pasteboard's contents with text,
// as -[NSPasteboard clearContents] followed by setString:forType: with
// NSPasteboardTypeString. NSPasteboard is not on AppKit's main-thread-only
// list, and these calls go to the pasteboard server, so they are made from the
// calling goroutine.
func pasteboardSetString(text string) error {
	if err := loadAppKit(); err != nil {
		return err
	}
	var ok bool
	var err error
	withAutoreleasePool(func() {
		str := newNSString(text)
		if str == 0 {
			err = fmt.Errorf("text is not valid UTF-8")
			return
		}
		typ := objc.ID(clsNSString).Send(selStringWithUTF8String, nsPasteboardTypeString)
		pb := objc.ID(clsNSPasteboard).Send(selGeneralPasteboard)
		pb.Send(selClearContents)
		ok = objc.Send[bool](pb, selSetStringForType, str, typ)
	})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("pasteboard refused the string")
	}
	return nil
}

// pasteboardString returns up to limit bytes of the general pasteboard's
// NSPasteboardTypeString contents, or "" when it holds no string.
func pasteboardString(limit int) (string, error) {
	if err := loadAppKit(); err != nil {
		return "", err
	}
	var text string
	withAutoreleasePool(func() {
		typ := objc.ID(clsNSString).Send(selStringWithUTF8String, nsPasteboardTypeString)
		pb := objc.ID(clsNSPasteboard).Send(selGeneralPasteboard)
		text = goStringFromNSString(pb.Send(selStringForType, typ), limit)
	})
	return text, nil
}

// workspaceOpenURL opens rawURL with its default handler through
// -[NSWorkspace openURL:].
func workspaceOpenURL(rawURL string) error {
	if err := loadAppKit(); err != nil {
		return err
	}
	var ok, parsed bool
	withAutoreleasePool(func() {
		str := newNSString(rawURL)
		if str == 0 {
			return
		}
		u := objc.ID(clsNSURL).Send(selURLWithString, str)
		if u == 0 {
			return
		}
		parsed = true
		ws := objc.ID(clsNSWorkspace).Send(selSharedWorkspace)
		ok = objc.Send[bool](ws, selOpenURL, u)
	})
	if !parsed {
		return fmt.Errorf("invalid URL %q", rawURL)
	}
	if !ok {
		return fmt.Errorf("no application opened %q", rawURL)
	}
	return nil
}
