import { useQuery } from '@tanstack/react-query';
import { getCapture } from './captures';
import type { Capture } from './types';

export function isActiveStatus(status: Capture['status']): boolean {
  return status === 'queued' || status === 'processing';
}

export function isActiveCapture(capture: Capture | undefined): boolean {
  return capture !== undefined && isActiveStatus(capture.status);
}

export function useCapture(id: number) {
  return useQuery({
    queryKey: ['capture', id],
    queryFn: () => getCapture(id),
    refetchInterval: (query) => (isActiveCapture(query.state.data) ? 1000 : false),
  });
}
