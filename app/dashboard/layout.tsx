'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { SocketProvider } from '@/components/socket-provider';
import { Sidebar } from '@/components/sidebar';
import { ModeBanner } from '@/components/mode-banner';
import { LoadingSpinner } from '@/components/loading-spinner';
import { getAuthToken, isAuthStoragePersistent } from '@/lib/auth-storage';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [authorized, setAuthorized] = useState(false);
  const [storageBlocked, setStorageBlocked] = useState(false);

  useEffect(() => {
    const token = getAuthToken();
    if (!token) {
      router.push('/login');
    } else {
      setStorageBlocked(!isAuthStoragePersistent());
      setAuthorized(true);
    }
  }, [router]);

  if (!authorized) {
    return (
      <div className="h-screen flex items-center justify-center bg-background">
        <LoadingSpinner size="lg" />
      </div>
    );
  }

  return (
    <SocketProvider>
      <div className="flex h-screen overflow-hidden bg-background text-foreground">
        <Sidebar />
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <main className="flex-1 overflow-y-auto p-6 lg:p-8">
            <div className="max-w-7xl mx-auto">
              {storageBlocked && (
                <div className="mb-4 p-3 bg-muted border border-border rounded-lg text-xs text-muted-foreground">
                  Browser storage is blocked. Your session will end when this page is reloaded.
                </div>
              )}
              {children}
            </div>
          </main>
        </div>
      </div>
    </SocketProvider>
  );
}
