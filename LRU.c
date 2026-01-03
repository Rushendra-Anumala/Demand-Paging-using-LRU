#ifdef VERBOSE
    #define PRINT(fmt, ...)  
    #define VPRINT(fmt, ...) printf(fmt, ##__VA_ARGS__)
#else
    #define PRINT(fmt, ...)  printf(fmt, ##__VA_ARGS__)
    #define VPRINT(fmt, ...) 
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <limits.h>
#include <time.h>

#define PAGE_SIZE 4096 
#define TOTAL_MEMORY (64 * 1024 * 1024)
#define OS_RESERVED (16 * 1024 * 1024)
#define USER_MEMORY (48 * 1024 * 1024)
#define TOTAL_FRAMES (TOTAL_MEMORY / PAGE_SIZE)
#define USER_FRAMES (USER_MEMORY / PAGE_SIZE)
#define PAGE_TABLE_SIZE 2048
#define ESSENTIAL_PAGES 10
#define NFFMIN 1000

// Frame Free List entry
typedef struct {
    int frame;      
    int last_owner; 
    int page_num;   
} FFLEntry;

// Process structure
typedef struct {
    int pid;
    int array_size;
    int *search_keys;
    int current_search;
    unsigned short *page_table;  
    unsigned short *history;
    int frames_used;
    
    unsigned long page_accesses;
    unsigned long page_faults;
    unsigned long page_replacements;
    unsigned long attempt1_success;
    unsigned long attempt2_success;
    unsigned long attempt3_success;
    unsigned long attempt4_success;
} Process;

Process* processes;
FFLEntry* fflist;
int nff; 
int n, m; 

void initialize_system();
void run_simulation();
void process_binary_search(int pid);
int get_free_frame(int pid, int page_num);
void return_frames_to_fflist(int pid);
void update_reference_bits(int pid);
int find_victim_page(int pid);
void print_statistics();

// Initialize the system
void initialize_system() {
    FILE *fp = fopen("search.txt", "r");
    
    fscanf(fp, "%d %d", &n, &m);
    
    processes = (Process*)malloc(n * sizeof(Process));
    for (int i = 0; i < n; i++) {
        processes[i].pid = i;
        fscanf(fp, "%d", &processes[i].array_size);
        processes[i].search_keys = (int*)malloc(m * sizeof(int));
        for (int j = 0; j < m; j++) {
            fscanf(fp, "%d", &processes[i].search_keys[j]);
        }
        processes[i].current_search = 0;
        processes[i].page_table = (unsigned short*)calloc(PAGE_TABLE_SIZE, sizeof(unsigned short));
        processes[i].history = (unsigned short*)calloc(PAGE_TABLE_SIZE, sizeof(unsigned short));
        
        for (int j = 0; j < ESSENTIAL_PAGES; j++) {
            processes[i].history[j] = 0xFFFF;
        }
        
        processes[i].frames_used = 0;
        
        processes[i].page_accesses = 0;
        processes[i].page_faults = 0;
        processes[i].page_replacements = 0;
        processes[i].attempt1_success = 0;
        processes[i].attempt2_success = 0;
        processes[i].attempt3_success = 0;
        processes[i].attempt4_success = 0;
    }
    
    fclose(fp);
    
    fflist = (FFLEntry*)malloc(USER_FRAMES * sizeof(FFLEntry));
    for (int i = 0; i < USER_FRAMES; i++) {
        fflist[i].frame = i;
        fflist[i].last_owner = -1;
        fflist[i].page_num = -1;
    }
    nff = USER_FRAMES;
    
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < ESSENTIAL_PAGES; j++) {
            int frame_idx = --nff;
            int frame = fflist[frame_idx].frame;
            processes[i].page_table[j] = (1 << 15) | frame; 
            processes[i].frames_used++;
            
            fflist[frame_idx] = fflist[nff];
        }
    }
    
    VPRINT("+++ Kernel data initialized\n");
    VPRINT("+++ Initial number of free frames: %d\n", nff);
}

// Run the simulation
void run_simulation() {
    srand(time(NULL));
    
    int completed = 0;
    while (completed < n) {
        for (int i = 0; i < n; i++) {
            if (processes[i].current_search < m) {
                process_binary_search(i);
                update_reference_bits(i);
            }
        }
        
        completed = 0;
        for (int i = 0; i < n; i++) {
            if (processes[i].current_search >= m) {
                completed++;
            }
        }
    }
}


void process_binary_search(int pid) {
    Process *p = &processes[pid];
    int target = p->search_keys[p->current_search];
    int l = 0;
    int r = p->array_size - 1;
    
    VPRINT("\n+++ Process %d: Search %d\n", pid, p->current_search + 1);
    
    while (l < r) {
        int mid = (l + r) / 2;
        
        int page_num = ESSENTIAL_PAGES + (mid / 1024);
        
        p->page_accesses++;
        
        p->page_table[page_num] |= (1 << 14);
        
        bool page_valid = (p->page_table[page_num] & (1 << 15)) != 0;
        
        if (!page_valid) {
            p->page_faults++;
            VPRINT("\tFault on Page %d : ", page_num);
            
            int frame = get_free_frame(pid, page_num);
            
            p->page_table[page_num] = (1 << 15) | (1 << 14) | frame;
            
            p->history[page_num] = 0xFFFF;
        }
        
        if (target <= mid) r = mid;
        else l = mid + 1;
    }
    
    p->current_search++;
    
    if (p->current_search >= m) {
        // VPRINT("Process %d has completed all searches\n", pid);
        return_frames_to_fflist(pid);
    }
}


int get_free_frame(int pid, int page_num) {
    Process *p = &processes[pid];
    int frame = -1;
    
    if (nff > NFFMIN) {
        nff--;
        frame = fflist[nff].frame;
        VPRINT("Free frame %d found\n", frame);
    } else {
        p->page_replacements++;
        
        int victim_page = find_victim_page(pid);
        
        int victim_frame = p->page_table[victim_page] & 0x3FFF;
        
        VPRINT("To replace Page %d at Frame %d [history = %d]\n", victim_page, victim_frame, p->history[victim_page]);
        
        p->page_table[victim_page] &= ~(1 << 15);
        
        bool success = false;
        for (int i = 0; i < nff; i++) {
            if (fflist[i].last_owner == pid && fflist[i].page_num == page_num) {
                frame = fflist[i].frame;
                
                fflist[i] = fflist[nff-1];
                nff--;
                
                p->attempt1_success++;
                success = true;
                VPRINT("\t\tAttempt 1: Page %d found in free frame %d\n", page_num, frame);
                break;
            }
        }
        
        if (!success) {
            for (int i = 0; i < nff; i++) {
                if (fflist[i].last_owner == -1) {
                    frame = fflist[i].frame;
                    
                    fflist[i] = fflist[nff-1];
                    nff--;
                    
                    p->attempt2_success++;
                    success = true;
                    VPRINT("\t\tAttempt 2: Free frame %d owned by no process found\n", frame);
                    break;
                }
            }
        }
        
        if (!success) {
            for (int i = 0; i < nff; i++) {
                if (fflist[i].last_owner == pid) {
                    frame = fflist[i].frame;
                    int old_page = fflist[i].page_num;
                    
                    fflist[i] = fflist[nff-1];
                    nff--;
                    
                    p->attempt3_success++;
                    success = true;
                    VPRINT("\t\tAttempt 3: Own page %d found in free frame %d\n", old_page, frame);
                    break;
                }
            }
        }
        
        if (!success) {
            int random_idx = rand() % nff;
            frame = fflist[random_idx].frame;
            int last_owner = fflist[random_idx].last_owner;
            
            fflist[random_idx] = fflist[nff-1];
            nff--;
            
            p->attempt4_success++;
            VPRINT("\t\tAttempt 4: Free frame %d owned by Process %d chosen\n", frame, last_owner);
        }
        
        fflist[nff].frame = victim_frame;
        fflist[nff].last_owner = pid;
        fflist[nff].page_num = victim_page;
        nff++;
    }
    
    return frame;
}


void return_frames_to_fflist(int pid) {
    Process *p = &processes[pid];
    
    for (int i = 0; i < PAGE_TABLE_SIZE; i++) {
        if (p->page_table[i] & (1 << 15)) {
            int frame = p->page_table[i] & 0x3FFF;
            
            fflist[nff].frame = frame;
            fflist[nff].last_owner = -1;
            fflist[nff].page_num = -1;
            nff++;
            
            p->page_table[i] &= ~(1 << 15);
            p->frames_used--;
        }
    }
    
    // VPRINT("Process %d has exited, returned all frames to FFLIST. NFF=%d\n", 
    //        pid, nff);
}

void update_reference_bits(int pid) {
    Process *p = &processes[pid];
    
    for (int i = 0; i < PAGE_TABLE_SIZE; i++) {
        if (p->page_table[i] & (1 << 15)) {
            p->history[i] >>= 1;
            
            if (p->page_table[i] & (1 << 14)) {
                p->history[i] |= (1 << 15);
            }
            
            p->page_table[i] &= ~(1 << 14);
        }
    }
}

int find_victim_page(int pid) {
    Process *p = &processes[pid];
    int victim_page = -1;
    unsigned short min_history = 0xFFFF;
    
    for (int i = ESSENTIAL_PAGES; i < PAGE_TABLE_SIZE; i++) {
        if ((p->page_table[i] & (1 << 15)) && 
            (p->history[i] < min_history)) {
            min_history = p->history[i];
            victim_page = i;
        }
    }
    
    return victim_page;
}

void print_statistics() {
    unsigned long total_accesses = 0;
    unsigned long total_faults = 0;
    unsigned long total_replacements = 0;
    unsigned long total_attempt1 = 0;
    unsigned long total_attempt2 = 0;
    unsigned long total_attempt3 = 0;
    unsigned long total_attempt4 = 0;
    
    printf("+++ Page access summary\n");
    printf("PID\tAccesses\tFaults\t\t\tReplacements\t\t\tAttempts\n");
    
    for (int i = 0; i < n; i++) {
        Process *p = &processes[i];
        
        printf("%d\t%lu\t\t%lu\t(%.2f%%)\t%lu\t(%.2f%%)\t%lu + %lu + %lu + %lu (%.2f%% + %.2f%% + %.2f%% + %.2f%%)\n",
            p->pid,
            p->page_accesses,
            p->page_faults,
            (p->page_faults * 100.0) / p->page_accesses,
            p->page_replacements,
            (p->page_replacements * 100.0) / p->page_accesses,
            p->attempt1_success,
            p->attempt2_success,
            p->attempt3_success,
            p->attempt4_success,
            (p->page_replacements > 0) ? (p->attempt1_success * 100.0) / p->page_replacements : 0.0,
            (p->page_replacements > 0) ? (p->attempt2_success * 100.0) / p->page_replacements : 0.0,
            (p->page_replacements > 0) ? (p->attempt3_success * 100.0) / p->page_replacements : 0.0,
            (p->page_replacements > 0) ? (p->attempt4_success * 100.0) / p->page_replacements : 0.0);
        
        total_accesses += p->page_accesses;
        total_faults += p->page_faults;
        total_replacements += p->page_replacements;
        total_attempt1 += p->attempt1_success;
        total_attempt2 += p->attempt2_success;
        total_attempt3 += p->attempt3_success;
        total_attempt4 += p->attempt4_success;
    }
    
    printf("\nTotal\t%lu\t\t%lu\t(%.2f%%)\t%lu\t(%.2f%%)\t%lu + %lu + %lu + %lu (%.2f%% + %.2f%% + %.2f%% + %.2f%%)\n",
        total_accesses,
        total_faults,
        (total_faults * 100.0) / total_accesses,
        total_replacements,
        (total_replacements * 100.0) / total_accesses,
        total_attempt1,
        total_attempt2,
        total_attempt3,
        total_attempt4,
        (total_replacements > 0) ? (total_attempt1 * 100.0) / total_replacements : 0.0,
        (total_replacements > 0) ? (total_attempt2 * 100.0) / total_replacements : 0.0,
        (total_replacements > 0) ? (total_attempt3 * 100.0) / total_replacements : 0.0,
        (total_replacements > 0) ? (total_attempt4 * 100.0) / total_replacements : 0.0);
}

void cleanup() {
    for (int i = 0; i < n; i++) {
        free(processes[i].search_keys);
        free(processes[i].page_table);
        free(processes[i].history);
    }
    free(processes);
    free(fflist);
}

int main() {
    initialize_system();
    
    run_simulation();
    
    print_statistics();
    
    cleanup();
    
    return 0;
}